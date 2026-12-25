"""MCP oracle server for Rowan v2: answers an agent's own questions about a repo.

An A/B test found that an agent handed the full finding list anchored on it and
missed bugs. So no tool here returns the finding list. `scan` returns counts and
coverage gaps; the agent then asks `check_flow(file, line)` about code it already
suspects, and `explain(finding_id)` for one finding's evidence. Only taint-flow
findings are offered as positive answers.

Every reply is JSON text with sorted keys, so the same question about the same scan
gets the same bytes.

Requires the optional `mcp` dependency: pipx install "rowan-sast[mcp]".
Run with: rowan-mcp
"""

import ast
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from rowan2 import agents, models, opengrep, resolve_go, resolve_py, resolve_ts
from rowan2.guards import (
    explain_near_misses,
    filter_guarded,
    guard_only_line_map,
    with_near_misses,
)
from rowan2.rules import load_rules
from rowan2.scan import scan as run_scan
from rowan2.schema import FLOW_TIERS, EvidenceTier, Finding, FlowStep, ScanResult, Severity

UNPROVEN_NOTE = "Pattern match only: no flow from untrusted input was computed. Not a proven bug."


@dataclass(frozen=True)
class _Cached:
    result: ScanResult
    file_hashes: dict[str, str]  # repo-relative path -> state, taken before the scan
    python: str | None
    languages: dict[str, str]  # each analyzed file -> its coverage key
    deps: dict[str, str]  # what the TypeScript resolver read outside the repo's sources
    raw_findings: tuple[Finding, ...] = ()
    raw_hashes: dict[str, str] = field(default_factory=dict)
    py_sources: dict[str, bytes] = field(default_factory=dict)


def _snapshot_cached(
    root: Path,
    result: ScanResult,
    states: dict[str, str],
    key: str | None,
    languages: dict[str, str],
    deps: dict[str, str],
    suppressed: list[Finding],
) -> _Cached:
    # A suppressed prompt flow never went through agents.link, so it cannot come back
    # as it is.
    dropped = [f for f in suppressed if not f.rule.startswith(agents.PREFIX)]
    raw = tuple([*result.findings, *dropped])
    py_sources = {}
    for rel, lang in languages.items():
        if lang == "python":
            data = opengrep.read_source(root / rel, root)
            if data is not None:
                py_sources[rel] = data
    return _Cached(result, states, key, languages, deps, raw, dict(states), py_sources)


# Resolved repo root -> its latest scan. A rescan replaces the entry when anything the
# scan read (source, model and config files, and the TypeScript compiler's other
# inputs) or the interpreter changed.
#
# Bounded: only the most recently scanned repos are kept (insertion order, oldest
# first). A long-lived server that scans many repos must not grow without bound,
# and stale entries must not keep making relative-path calls fail as ambiguous.
# Five is a handful, not a measurement: an agent normally works in one repo at a
# time, and a dropped repo is simply rescanned on demand, its old finding ids
# then no longer resolving in explain.
_MAX_CACHED_SCANS = 5
_CACHE: dict[Path, _Cached] = {}


def _remember(root: Path, cached: _Cached) -> None:
    """Keep `cached` as the most recently scanned repo, dropping the oldest past
    the bound. Re-scanning a cached repo refreshes it, including a cache hit."""
    _CACHE.pop(root, None)
    _CACHE[root] = cached
    while len(_CACHE) > _MAX_CACHED_SCANS:
        _CACHE.pop(next(iter(_CACHE)))


def _json(doc: dict) -> str:
    return json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def _error(message: str) -> str:
    return _json({"error": message})


def _under(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _within(path: Path, root: Path) -> bool:
    """True if `path`, with every symlink resolved, is `root` or under it."""
    try:
        return _under(path.resolve(), root.resolve())
    except (OSError, RuntimeError):  # RuntimeError: a symlink loop before Python 3.13
        return False


def _allowed_roots() -> list[Path]:
    """`ROWAN_MCP_ROOTS` (os.pathsep-separated), else the server's cwd, as in v1.

    A prompt-injected agent must not be able to scan `~` or a sibling repository and
    read its source lines back through explain or check_flow.
    """
    raw = os.environ.get("ROWAN_MCP_ROOTS", "")
    roots = [Path(r).expanduser() for r in raw.split(os.pathsep) if r.strip()]
    return [r.resolve() for r in roots] or [Path.cwd().resolve()]


def _allowed_pythons() -> list[Path]:
    """`ROWAN_MCP_PYTHONS` (os.pathsep-separated): the interpreters scan(python=...) may
    run. Empty by default, so a caller cannot make the server run a program of its choice.
    Compared as named, not resolved: a venv's python is a link to the base interpreter."""
    raw = os.environ.get("ROWAN_MCP_PYTHONS", "")
    return [Path(p).expanduser().absolute() for p in raw.split(os.pathsep) if p.strip()]


# Read by the resolvers at the repo root, and go.work, which picks a Go workspace's
# modules. Each resolver's deeper reads are its own: the TypeScript resolver reports
# them (resolve_ts.dependencies), the Go resolver's go.mod and go.sum files and where
# their replaces resolve are resolve_go.module_files.
_ROOT_CONFIGS = (*resolve_py.CONFIG_FILES, "tsconfig.json", "jsconfig.json", "go.work")


def _inputs(root: Path) -> tuple[dict[str, str], dict[str, str]]:
    """(states, languages): the state of every file a scan of root reads (source in
    every language, model files, the resolvers' configs), and the coverage key of
    each analyzed one. Equal states mean an equal scan."""
    languages = {}
    for rel in opengrep.discover(root, set(opengrep.EXTENSIONS))[1]:
        languages[rel] = next(
            lang for lang, exts in opengrep.EXTENSIONS.items() if rel.endswith(exts)
        )
    for rel in models.discover_models(root):
        languages.setdefault(rel, "models")
    go = [rel for rel, lang in languages.items() if lang == "go"]
    mod_files, replaces = resolve_go.module_files(root, go)
    configs = [*_ROOT_CONFIGS, *mod_files]
    states = {rel: resolve_ts.path_state(root / rel) for rel in [*languages, *configs]}
    # Where each replace resolves (a NUL is in no file name): a retargeted symlink
    # changes it with no file changing.
    states["\0go replaces"] = json.dumps(replaces, sort_keys=True)
    return states, languages


def _summary(root: Path, result: ScanResult) -> dict:
    by_severity = {s.value: 0 for s in Severity}
    by_tier = {t.value: 0 for t in EvidenceTier}
    for f in result.findings:
        by_severity[f.severity.value] += 1
        by_tier[f.evidence_tier.value] += 1
    gaps = {
        lang: cov.model_dump(mode="json", exclude={"failed_files"})
        for lang, cov in result.coverage.items()
    }
    return {
        "root": str(root),
        "input_hash": result.input_hash,
        "engine_version": result.engine_version,
        "rules_version": result.rules_version,
        "finding_count": len(result.findings),
        "by_severity": by_severity,
        "by_evidence_tier": by_tier,
        "coverage_gaps": gaps,
        "next": (
            "This scan does not list findings. Ask check_flow(file, line) about code you "
            "suspect, explain(finding_id) for one finding's evidence, and coverage() for "
            "what the scan could not see."
        ),
    }


def scan(path: str, python: str | None = None) -> str:
    """Scan a repository directory once and keep the result for the other tools.

    `path` must be an ABSOLUTE directory path inside the server's allowed roots.
    `python` is optionally the project's interpreter, so calls into installed
    dependencies resolve; it is run, so it must be listed in the server's
    ROWAN_MCP_PYTHONS, and one inside an allowed root or a scanned repo is refused.

    Returns only a summary: finding counts by severity and evidence tier, and
    coverage gaps (files failed, calls unresolved, resource bounds hit). It never
    lists findings. Calling it again on an unchanged repo returns the cached scan.
    Only the five most recently scanned repos are kept; scanning a sixth drops
    the oldest, whose finding ids then no longer resolve in explain.
    """
    target = Path(path).expanduser()
    roots = _allowed_roots()
    if not any(_within(target, r) for r in roots):
        allowed = os.pathsep.join(map(str, roots))
        return _error(
            f"{path} is outside the allowed roots: {allowed} (set ROWAN_MCP_ROOTS to change)"
        )
    root = target.resolve()
    if not root.is_dir():
        return _error(
            f"{path} is not a directory; pass the repository directory, as an absolute path"
        )
    interpreter = None
    if python:
        interpreter = Path(python).expanduser().absolute()
        if not interpreter.is_file():
            return _error(f"python interpreter not found: {python}")
        # Anything under an allowed root may be a repo's, or written by the agent, and
        # an interpreter loads the .pth files beside it. Checked as named (directories
        # resolved) and as finally resolved: a repo's own .venv python can be a symlink
        # out of the repo yet still load the repo's .pth files.
        named = interpreter.parent.resolve() / interpreter.name
        for trusted in [*roots, *_CACHE]:
            if _under(named, trusted) or _within(interpreter, trusted):
                return _error(
                    f"refusing python {python}: it is inside {trusted}, an allowed root or a "
                    "scanned repo, whose contents a repo or agent controls, and the resolver "
                    "runs it. Pass an interpreter from outside every allowed root and "
                    "scanned repo."
                )
        # Not being in a repo is not enough: an agent that can write a file anywhere
        # else could name it. Only an interpreter the operator listed is run.
        if interpreter not in _allowed_pythons():
            return _error(
                f"refusing python {python}: it is not listed in ROWAN_MCP_PYTHONS "
                "(set it in the server's environment to the interpreters it may run)"
            )
    key = str(interpreter) if interpreter else None
    try:
        ruleset = load_rules()
        states, languages = _inputs(root)
        cached = _CACHE.get(root)
        if (
            cached is None
            or cached.file_hashes != states
            or cached.deps != resolve_ts.dependencies(root)
            or cached.python != key
        ):
            suppressed: list[Finding] = []
            result = run_scan(root, ruleset, interpreter, suppressed=suppressed)
            # Taken after the scan: only then does the resolver know what it read.
            deps = resolve_ts.dependencies(root)
            _remember(
                root, _snapshot_cached(root, result, states, key, languages, deps, suppressed)
            )
        else:
            _remember(root, cached)
    except (opengrep.OpengrepError, ValueError, OSError) as exc:
        return _error(f"scan failed: {type(exc).__name__}: {exc}")
    return _json(_summary(root, _CACHE[root].result))


def _locate(file: str) -> tuple[Path, _Cached, str] | str:
    """The cached scan and repo-relative path for `file`, or an error message.

    The resolved path must stay inside the scanned root, so `..` and symlinks that
    point out of the repo are refused.
    """
    path = Path(file).expanduser()
    if path.is_absolute():
        named = Path(os.path.normpath(path))
        roots = [r for r in _CACHE if _under(named, r) or _within(path, r)]
        if not roots:
            return f"no scan cached for a repo containing {file}; call scan on the repo first"
        root = max(roots, key=lambda r: len(r.parts))
    elif not _CACHE:
        return "no scan cached; call scan on the repo first"
    elif len(_CACHE) > 1:
        return "several repos are scanned; pass an absolute path"
    else:
        root = next(iter(_CACHE))
        path = root / path
    if not _within(path, root):
        return f"refused: {file} resolves outside the scanned root {root}"
    resolved = path.resolve()
    if not resolved.is_file():
        return f"no such file: {file}"
    return root, _CACHE[root], resolved.relative_to(root).as_posix()


def _statement_lines(source: str, line: int) -> tuple[int, int]:
    """The line span of the innermost statement holding `line`. A compound statement
    (def, if, with...) counts only its header lines. Falls back to the line itself."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):  # nested past its limits
        return line, line
    best = (line, line)
    best_size = None
    for node in ast.walk(tree):
        if not isinstance(node, ast.stmt):
            continue
        body = getattr(node, "body", None)
        if isinstance(node, ast.Match):
            first = node.cases[0].pattern.lineno
        elif isinstance(body, list) and body:
            first = body[0].lineno
        else:
            first = None
        end = node.end_lineno or node.lineno
        if first is not None:
            end = max(node.lineno, first - 1)
        if node.lineno <= line <= end and (best_size is None or end - node.lineno < best_size):
            best, best_size = (node.lineno, end), end - node.lineno
    return best


def _fully_analyzed(cached: _Cached, rel: str) -> bool:
    """Analyzed, and not listed as failed in its own language's coverage."""
    cov = cached.result.coverage.get(cached.languages.get(rel, ""))
    return cov is not None and rel not in cov.failed_files


def _unproven(f: Finding) -> dict:
    return {
        "id": f.id,
        "rule": f.rule,
        "evidence_tier": f.evidence_tier.value,
        "severity": f.severity.value,
        "note": UNPROVEN_NOTE,
    }


def check_flow(file: str, line: int) -> str:
    """Does untrusted input reach a sink at this line, or in the same statement?

    `file` is an absolute path or a path relative to the scanned repo. Answers from
    the cached scan; call scan first. When `file` changed since, the scan is refreshed
    first, as recheck does, and `rechecked` lists what changed. A "yes" is always a
    computed taint flow, with
    its full flow, evidence tier, assumptions and severity. Pattern-only matches are
    listed separately as unproven. `file_fully_analyzed` false means "no flow found"
    is not evidence of safety for this file.
    """
    if line < 1:
        return _error("line must be 1 or more")
    located = _locate(file)
    if isinstance(located, str):
        return _error(located)
    root, cached, rel = located
    rechecked = None
    if rel in cached.file_hashes and resolve_ts.path_state(root / rel) != cached.file_hashes[rel]:
        try:
            rechecked = _refresh(root, cached, rel)
        except (opengrep.OpengrepError, ValueError, OSError) as exc:
            return _error(f"recheck failed: {type(exc).__name__}: {exc}")
        cached = _CACHE[root]
    lo, hi = line, line
    if rel.endswith(".py"):
        source = (root / rel).read_bytes().decode("utf-8", errors="replace")
        lo, hi = _statement_lines(source, line)
    matches = [f for f in cached.result.findings if f.sink.file == rel and lo <= f.sink.line <= hi]
    proven = [f for f in matches if f.evidence_tier in FLOW_TIERS]
    near_misses: list[dict] = []
    seen_misses: set[tuple[int, str]] = set()
    for f in matches:
        for miss in explain_near_misses(root, f):
            key = (miss["line"], miss["kind"])
            if key not in seen_misses:
                seen_misses.add(key)
                near_misses.append(miss)
    full = _fully_analyzed(cached, rel)
    unresolved = sum(cov.calls_unresolved for cov in cached.result.coverage.values())
    timed_out = sum(cov.runs_timed_out for cov in cached.result.coverage.values())
    where = f"{rel} lines {lo}-{hi}" if lo != hi else f"{rel} line {lo}"
    if proven:
        answer = f"Untrusted input reaches a sink at {where}: {len(proven)} computed flow(s)."
    else:
        answer = f"No flow found from untrusted input to a sink at {where}."
        if not full:
            answer += " This file was not fully analyzed, so this is not evidence of safety."
        if unresolved:
            answer += (
                f" {unresolved} calls in the repo were not followed; flows through them are unseen."
            )
        if timed_out:  # issue #121: a timed-out run can drop a whole round of the walk
            answer += (
                f" {timed_out} cross-file runs hit the time limit or failed, so flows through calls"
                " may be missing."
            )
    return _json(
        {
            "file": rel,
            "line": line,
            "statement_lines": [lo, hi],
            "flow_found": bool(proven),
            "flows": [f.model_dump(mode="json") for f in proven],
            "unproven": [_unproven(f) for f in matches if f not in proven],
            "near_miss_guards": near_misses,
            "file_fully_analyzed": full,
            "repo_calls_unresolved": unresolved,
            "repo_runs_timed_out": timed_out,
            "answer": answer,
            **({} if rechecked is None else {"rechecked": rechecked}),
        }
    )


def _fast_guard_recheck(
    root: Path,
    cached: _Cached,
    rel: str,
    states: dict[str, str],
    languages: dict[str, str],
    deps: dict[str, str],
) -> _Cached | None:
    """When only `rel` changed since the base scan and its AST differs only by
    early-exit `if` guards, remap line numbers and re-run `filter_guarded` in memory."""
    if not cached.raw_hashes or deps != cached.deps or set(states) != set(cached.raw_hashes):
        return None
    changed_from_raw = [k for k in states if states[k] != cached.raw_hashes[k]]
    # None changed: `rel` is back to its base text, which the fast path rebuilds too.
    if changed_from_raw not in ([], [rel]) or rel not in cached.py_sources:
        return None
    new_bytes = opengrep.read_source(root / rel, root)
    if new_bytes is None:
        return None
    try:
        old_src = cached.py_sources[rel].decode("utf-8")
        new_src = new_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    line_map = guard_only_line_map(old_src, new_src)
    if line_map is None:
        return None
    # Only Python sinks are re-checked: a TypeScript or Go guard check needs the call
    # edges of a full scan, and an edit to a Python file changes neither.
    py_scanned = [p for p, lang in languages.items() if lang == "python"]
    others = [f for f in cached.result.findings if languages.get(f.sink.file) != "python"]
    remapped: list[Finding] = []
    for f in cached.raw_findings:
        if languages.get(f.sink.file) != "python":
            continue
        if any(s.file == rel for s in f.flow):
            flow = [
                FlowStep(**{**s.model_dump(), "line": line_map.get(s.line, s.line)})
                if s.file == rel
                else s
                for s in f.flow
            ]
            data = f.model_dump()
            data.pop("id", None)
            data.pop("severity", None)
            data["flow"] = flow
            remapped.append(Finding(**data))
        else:
            remapped.append(f)
    kept, _ = filter_guarded(root, remapped, scanned=py_scanned)
    kept = with_near_misses(root, kept)
    source_files = [p for p, lang in sorted(languages.items()) if lang != "models"]
    new_hash = opengrep.hash_inputs((p, root / p) for p in source_files)
    result = ScanResult(
        engine_version=cached.result.engine_version,
        rules_version=cached.result.rules_version,
        input_hash=new_hash,
        coverage=cached.result.coverage,
        findings=[*others, *kept],
    )
    return _Cached(
        result,
        states,
        cached.python,
        languages,
        deps,
        cached.raw_findings,
        cached.raw_hashes,
        cached.py_sources,
    )


def _refresh(root: Path, cached: _Cached, rel: str) -> list[str]:
    """Bring the cached scan of `root` up to date after an edit to `rel`, and return the
    repo-relative paths that changed. The guard fast path when only early-exit guards
    in `rel` changed, else a full scan (which reuses the per-file caches)."""
    states, languages = _inputs(root)
    deps = resolve_ts.dependencies(root)
    changed = sorted(
        (set(states) ^ set(cached.file_hashes))
        | {k for k in states if k in cached.file_hashes and states[k] != cached.file_hashes[k]}
    )
    if not changed and deps == cached.deps:
        _remember(root, cached)
        return changed
    fast = _fast_guard_recheck(root, cached, rel, states, languages, deps)
    if fast is not None:
        _remember(root, fast)
        return changed
    ruleset = load_rules()
    interpreter = Path(cached.python) if cached.python else None
    suppressed: list[Finding] = []
    result = run_scan(root, ruleset, interpreter, suppressed=suppressed)
    deps = resolve_ts.dependencies(root)
    _remember(
        root, _snapshot_cached(root, result, states, cached.python, languages, deps, suppressed)
    )
    return changed


def recheck(file: str, line: int | None = None) -> str:
    """Re-verify an edited file (and optionally a sink line in it) in a scanned repo.

    Refreshes the cached scan incrementally for the repository containing `file`,
    using an in-memory AST guard fast path when only early-exit guards changed and
    per-file engine/resolver caches otherwise. When `line` is given, immediately
    returns the `check_flow(file, line)` answer (plus `rechecked` and `input_hash`);
    otherwise returns the updated scan summary.
    """
    if line is not None and line < 1:
        return _error("line must be 1 or more")
    located = _locate(file)
    if isinstance(located, str):
        return _error(located)
    root, cached, rel = located
    try:
        changed = _refresh(root, cached, rel)
    except (opengrep.OpengrepError, ValueError, OSError) as exc:
        return _error(f"recheck failed: {type(exc).__name__}: {exc}")
    if line is None:
        return _json({**_summary(root, _CACHE[root].result), "rechecked": changed})
    flow_doc = json.loads(check_flow(file, line))
    return _json(
        {
            **flow_doc,
            "rechecked": changed,
            "input_hash": _CACHE[root].result.input_hash,
        }
    )


def explain(finding_id: str) -> str:
    """One finding's full evidence: flow steps, evidence tier, assumptions, severity.

    `proven` is true only for a taint-flow finding. Ids come from check_flow.
    """
    for root in sorted(_CACHE):
        for f in _CACHE[root].result.findings:
            if f.id == finding_id:
                doc = {
                    "root": str(root),
                    "proven": f.evidence_tier in FLOW_TIERS,
                    "near_miss_guards": explain_near_misses(root, f),
                }
                if not doc["proven"]:
                    doc["note"] = UNPROVEN_NOTE
                return _json({**doc, "finding": f.model_dump(mode="json")})
    return _error(f"no finding {finding_id} in any cached scan; ids come from check_flow")


def coverage() -> str:
    """What each cached scan could not see: files that failed or hit a resource
    bound (listed by path), and calls the cross-file layer could not follow
    (calls_unresolved). Absence of a flow there is not evidence of safety."""
    if not _CACHE:
        return _error("no scan cached; call scan on the repo first")
    skipped = ", ".join(sorted(opengrep.SKIP_DIRS))
    top = ", ".join(sorted(opengrep.ROOT_SKIP_DIRS))
    scans = {}
    for root, cached in sorted(_CACHE.items()):
        langs = cached.result.coverage
        # Coverage keys are languages, plus "models" for model files, which has no
        # source extensions of its own.
        exts = ", ".join(
            ext
            for lang in langs
            if lang in opengrep.EXTENSIONS
            for ext in opengrep.EXTENSIONS[lang]
        )
        scans[str(root)] = {
            "input_hash": cached.result.input_hash,
            "languages": {lang: cov.model_dump(mode="json") for lang, cov in langs.items()},
            "not_analyzed": (
                f"Files other than {exts}, symlinks, dot-directories, virtualenvs, "
                f"{skipped}, and top-level {top} (when source exists outside them)."
            ),
        }
    return _json({"scans": scans})


def build_server():
    """A FastMCP server with the five tools. Raises ImportError without mcp."""
    from mcp.server.fastmcp import FastMCP

    server = FastMCP("rowan")
    for tool in (scan, recheck, check_flow, explain, coverage):
        server.tool()(tool)
    return server


HELP = """Usage: rowan-mcp

  Rowan's MCP server for AI coding agents. It talks MCP over stdin and stdout, so an
  agent's MCP client starts it; it is not run by hand.

  Tools: scan(path) once, then check_flow(file, line) about code you suspect,
  recheck(file, line) after an edit, explain(finding_id), coverage(). scan returns
  counts, not a list of findings.

  Settings (environment):
    ROWAN_MCP_ROOTS    folders it may scan, separated by ':' (default: where it starts)
    ROWAN_MCP_PYTHONS  interpreters scan(python=...) may run, separated by ':'

  Needs the mcp extra: pipx install "rowan-sast[mcp]"."""


def main() -> None:
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        print(HELP)
        return
    try:
        server = build_server()
    except ImportError as exc:
        raise SystemExit(
            'The MCP server needs the optional mcp dependency: pipx install "rowan-sast[mcp]"'
        ) from exc
    server.run()


if __name__ == "__main__":
    main()
