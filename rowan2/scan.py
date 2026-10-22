"""One scan: Opengrep's in-file findings, then the cross-file layer when the Python
call resolver can run, merged into one ScanResult."""

import importlib.metadata
import subprocess
from pathlib import Path

from rowan2 import crossfile, opengrep
from rowan2.guards import filter_guarded
from rowan2.resolve_py import LangserverError, resolve_calls
from rowan2.rules import RuleSet
from rowan2.schema import LanguageCoverage, ScanResult


def scan(
    path: Path,
    ruleset: RuleSet,
    python: Path | None = None,
    timeout: int = 600,
    cache: bool = True,
) -> ScanResult:
    """Scan a file or directory. `python` is the project's interpreter, so the resolver
    sees its installed dependencies. A single file has no other files to follow calls
    into, so it gets the in-file scan only."""
    target = Path(path).resolve()
    if target.is_file():
        return _without_guarded(opengrep.scan(path, ruleset, timeout), target.parent)
    try:
        edges = resolve_calls(target, python, cache=cache)
    except LangserverError:
        # No call is followed. The schema has no field for a note, so the gap shows as
        # every call in the repo counted unresolved.
        result = opengrep.scan(path, ruleset, timeout)
        files = opengrep.discover(target, {"python"})[1]
        new, stats = [], crossfile.Stats(calls_unresolved=crossfile.count_calls(target, files))
        version = result.engine_version
    else:
        # Calls into repo code are followed by the cross-file layer, in-file scan included.
        opaque = crossfile.opaque_calls(target, edges)
        result = opengrep.scan(path, ruleset, timeout, crossfile.opaque_sanitizers(opaque))
        new, stats = crossfile.analyze(target, ruleset, edges, result.findings, opaque, timeout)
        version = f"{result.engine_version}; {_resolver_version(python)}"
    if "python" not in result.coverage:
        return _without_guarded(result, target)
    cov = result.coverage["python"].model_dump()
    cov["calls_unresolved"] += stats.calls_unresolved
    cov["bounds_hit"] += stats.bounds_hit
    return ScanResult(
        engine_version=version,
        rules_version=result.rules_version,
        input_hash=result.input_hash,
        coverage={**result.coverage, "python": LanguageCoverage(**cov)},
        findings=filter_guarded(target, [*result.findings, *new])[0],
    )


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


def _without_guarded(result: ScanResult, root: Path) -> ScanResult:
    """Drop findings an early-exit guard protects. Rebuilt, not copied, so finding
    ids are renumbered if a guarded duplicate drops out."""
    kept = filter_guarded(root, result.findings)[0]
    return ScanResult(**{**dict(result), "findings": kept})
