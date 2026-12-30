"""CLI for Rowan v2. A thin shell over rowan2.scan.scan and the schema's
output formats; no analysis happens here."""

import json
import sys
import tempfile
import textwrap
import traceback
from pathlib import Path
from typing import NoReturn

import click

from rowan2 import __version__, crossfile, diff, models, opengrep
from rowan2.rules import load_rules
from rowan2.scan import scan as run_scan
from rowan2.schema import Entry, Finding, ScanResult, Severity, to_canonical_json, to_sarif

FAIL_ON = ["low", "medium", "high", "critical"]

# A minimal command injection: one HTTP source flowing into one shell sink.
SELF_TEST_SNIPPET = """\
import os

from flask import request


def ping():
    os.system("ping -c 1 " + request.args.get("host"))
"""


def _one_line(text: object) -> str:
    return " ".join(str(text).split())


def _fail(message: str) -> NoReturn:
    click.echo(f"rowan: error: {_one_line(message)}", err=True)
    sys.exit(2)


# What each source kind is, in words a reader of the text report knows.
SOURCE_WORDS = {
    "http_input": "web request input",
    "tool_param": "AI tool arguments",
    "llm_output": "AI model output",
    "file": "file contents",
    "config": "configuration",
    "store": "stored data",
    "weak_random": "a predictable random generator",
    "exception": "a caught exception's details",
    "credential": "a password, key or token",
}


def _entry_label(entry: Entry) -> str:
    if entry.kind == "http":
        base = " ".join(p for p in ("/".join(entry.methods), entry.path) if p) or "http"
    else:
        base = f"{entry.kind}:{entry.tool or entry.kind}"
    return f"{base} ({entry.field})" if entry.field else base


def _group_findings(findings: list[Finding]) -> list[list[Finding]]:
    """Group findings that share a sink and source kind, preserving first-seen order."""
    grouped: dict[tuple, list[Finding]] = {}
    for f in findings:
        key = (
            f.rule,
            f.sink.file,
            f.sink.line,
            " ".join(f.sink.snippet.split()),
            f.source_kind,
        )
        grouped.setdefault(key, []).append(f)
    return list(grouped.values())


def _render_group(group: list[Finding], rep: Finding) -> list[str]:
    out = []
    where = f"{rep.sink.file}:{rep.sink.line}"
    source = (
        SOURCE_WORDS.get(rep.source_kind.value, rep.source_kind.value) if rep.source_kind else ""
    )
    head = f"{rep.severity.value.upper():8}  {where}  {rep.rule}"
    out.append(f"{head}, from {source}" if source else head)
    out.extend(
        textwrap.wrap(_one_line(rep.message), 86, initial_indent="  ", subsequent_indent="  ")
    )
    if len(group) > 1:
        labels: list[str] = []
        seen: set[str] = set()
        for f in group:
            items = (
                [_entry_label(e) for e in f.entries]
                if f.entries
                else [f"{f.flow[0].file}:{f.flow[0].line}"]
            )
            for label in items:
                if label not in seen:
                    seen.add(label)
                    labels.append(label)
        shown = labels[:8]
        if len(labels) > 8:
            shown.append(f"and {len(labels) - 8} more")
        out.extend(
            textwrap.wrap(
                f"Reached from {len(group)} paths: {', '.join(shown)}",
                86,
                initial_indent="  ",
                subsequent_indent="    ",
            )
        )
    if rep.in_unshipped_code and all(f.in_unshipped_code for f in group):
        out.append("  Rated low at most: the flow is only test, example, script or docs code.")
    if rep.assumptions:
        n = len(rep.assumptions)
        out.append(
            f"  Rowan assumed {n} thing{'s' if n > 1 else ''} here; the JSON report lists them."
        )
    out.append("")
    return out


def _text(result: ScanResult, note: str | None = None) -> str:
    """The report for people: each finding with what is wrong and how to fix it, what
    was read, and a plain verdict last."""
    lines = []
    groups = _group_findings(result.findings)
    reps = [max(group, key=lambda f: f.severity.rank) for group in groups]
    pairs = list(zip(groups, reps, strict=True))
    error_pairs = [
        (g, r)
        for g, r in pairs
        if r.rule == "py-error-exposure" or r.rule.startswith("py-error-exposure.")
    ]
    if len(error_pairs) > 3:
        regular_pairs = [
            (g, r)
            for g, r in pairs
            if not (r.rule == "py-error-exposure" or r.rule.startswith("py-error-exposure."))
        ]
        for group, rep in regular_pairs:
            lines.extend(_render_group(group, rep))
        top_rep = max(error_pairs, key=lambda p: p[1].severity.rank)[1]
        source = (
            SOURCE_WORDS.get(top_rep.source_kind.value, top_rep.source_kind.value)
            if top_rep.source_kind
            else ""
        )
        n_locs = len(error_pairs)
        files = {r.sink.file for _, r in error_pairs}
        head = (
            f"{top_rep.severity.value.upper():8}  {n_locs} locations across {len(files)} "
            f"file{'s' if len(files) != 1 else ''}  {top_rep.rule}"
        )
        lines.append(f"{head}, from {source}" if source else head)
        lines.extend(
            textwrap.wrap(
                _one_line(top_rep.message), 86, initial_indent="  ", subsequent_indent="  "
            )
        )
        examples = ", ".join(f"{r.sink.file}:{r.sink.line}" for _, r in error_pairs[:5])
        suffix = f" (and {n_locs - 5} more; see JSON report)" if n_locs > 5 else ""
        lines.extend(
            textwrap.wrap(
                f"Examples: {examples}{suffix}",
                86,
                initial_indent="  ",
                subsequent_indent="    ",
            )
        )
        if all(f.in_unshipped_code for g, _ in error_pairs for f in g):
            lines.append(
                "  Rated low at most: the flow is only test, example, script or docs code."
            )
        lines.append("")
    else:
        for group, rep in pairs:
            lines.extend(_render_group(group, rep))
    lines.append("Coverage:")
    for lang, cov in result.coverage.items():
        if cov.skipped_reason:
            lines.append(f"  {lang}: skipped ({cov.skipped_reason})")
            continue
        if not (cov.files_parsed or cov.files_failed or cov.failed_files):
            continue  # nothing of this language in the scan
        timed_out = (
            f", {cov.runs_timed_out} cross-file runs timed out or failed"
            if cov.runs_timed_out
            else ""
        )
        lines.append(
            f"  {lang}: {cov.files_parsed} parsed, {cov.files_failed} failed or skipped, "
            f"{cov.bounds_hit} hit a resource bound, "
            f"{cov.calls_unresolved} calls not followed across files{timed_out}"
        )
        lines.extend(f"    not analyzed: {path}" for path in cov.failed_files)
        if lang in ("javascript", "typescript"):
            total = cov.files_parsed + cov.files_failed
            non_bound = max(0, cov.files_failed - cov.bounds_hit)
            if non_bound > cov.files_parsed:
                lines.append(
                    f"    warning: {non_bound} of {total} {lang} files were skipped or"
                    " failed (for example minified bundles); scan unminified source if available."
                )
        if cov.unmodelled_packages:
            names = ", ".join(
                f"{name} ({n} file{'s' if n > 1 else ''})"
                for name, n in cov.unmodelled_packages.items()
            )
            lines.append(f"    unmodelled packages: {names}")
    # Coverage keys that are not source languages (models) have no extension list.
    exts = ", ".join(ext for lang in result.coverage for ext in opengrep.EXTENSIONS.get(lang, ()))
    skipped = ", ".join(sorted(opengrep.SKIP_DIRS))
    top = ", ".join(sorted(opengrep.ROOT_SKIP_DIRS))
    if exts:
        lines.append(
            f"Not analyzed: files other than {exts}, symlinks, dot-directories, virtualenvs,"
            f" {skipped}, and top-level {top} (when source exists outside them)."
        )
    if note:
        lines.append(note)
    lines.append("")
    if result.findings:
        n = len(groups)
        counts = {}
        for rep in reps:
            counts[rep.severity.value] = counts.get(rep.severity.value, 0) + 1
        order = [s.value for s in sorted(Severity, key=lambda s: s.rank, reverse=True)]
        by = ", ".join(f"{counts[s]} {s}" for s in order if s in counts)
        if len(groups) == len(result.findings):
            lines.append(
                f"{n} problem{'s' if n > 1 else ''} found ({by}). Each is a lead to check."
            )
        else:
            lines.append(
                f"{n} problem{'s' if n > 1 else ''} found ({by}; {len(result.findings)} paths total)."
                " Each is a lead to check."
            )
    else:
        lines.append("No problems found. That is not proof the code is safe: see Coverage.")
    return "\n".join(lines) + "\n"


def _render(result: ScanResult, fmt: str, note: str | None = None) -> str:
    if fmt == "json":
        return to_canonical_json(result)
    if fmt == "sarif":
        return json.dumps(to_sarif(result), sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    return _text(result, note)


@click.group(context_settings={"max_content_width": 88})
@click.version_option(__version__, prog_name="rowan")
def main():
    """Rowan finds security problems in your code. It reads your files and never runs
    or uploads them.

    \b
    First time:
      rowan install-engine    download the scan engine (once)
      rowan self-test         check that everything works
    \b
    Then:
      rowan scan .                         scan the current folder
      rowan scan . -f json -o report.json  save a report for tools
    """


SCAN_EXAMPLES = """\b
Examples:
  rowan scan .                          readable report
  rowan scan . -f json -o report.json   save a report for tools
  rowan scan . --fail-on high           for CI: exit 1 on high or critical
  rowan scan . --diff origin/main       only problems on lines changed since main

Exit codes: 0 scan finished, 1 a --fail-on match, 2 error or no file analyzed."""


@main.command(epilog=SCAN_EXAMPLES)
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(["text", "json", "sarif"]),
    default="text",
    help="Report format: text for people (default), json for tools, sarif for GitHub "
    "code scanning.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Save the report to a file.",
)
@click.option(
    "--fail-on",
    type=click.Choice(FAIL_ON),
    help="Exit 1 if a problem is this serious or worse (for CI).",
)
@click.option(
    "--diff",
    "base",
    metavar="BASE",
    help="Only report problems on lines changed since git ref BASE. The whole repo is still read.",
)
@click.option(
    "--exclude",
    "exclude",
    multiple=True,
    metavar="GLOB",
    help="Skip paths that match, such as `tests` or `src/gen/*`. Repeatable.",
)
@click.option(
    "--sca",
    is_flag=True,
    help="Also check your dependencies for known vulnerabilities. Sends package names "
    "and versions to osv.dev; off by default, so nothing goes over the network.",
)
@click.option(
    "--authz/--no-authz",
    default=True,
    help="Check web routes for missing permission checks (on by default): admin "
    "routes any logged-in user can call, records fetched by id without checking who "
    "owns them, routes with no login in an app that otherwise requires one, and MCP "
    "servers served over HTTP with no auth (and their custom routes). Pattern "
    "matches, medium severity at most. --no-authz turns it off.",
)
@click.option(
    "--more-checks",
    is_flag=True,
    help="Also run the setting checks still being measured on real code: literal "
    "signing keys, secrets compared with ==, tokens in URLs, CSRF protection turned "
    "off and user records sent whole. Medium severity at most.",
)
@click.option(
    "--python",
    "python",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Your project's Python (for example .venv/bin/python), so calls into installed "
    "packages are followed. Rowan runs it: only pass one you trust.",
)
@click.option(
    "--jobs",
    type=click.IntRange(min=1),
    metavar="N",
    default=6,
    show_default=True,
    help="CPU cores to use. Lower it on small machines (about 1 GB each on a large repo).",
)
@click.option(
    "--timeout",
    type=click.IntRange(min=1),
    metavar="SECONDS",
    default=600,
    show_default=True,
    help="Time limit for each analysis pass. Raise it for a large repo on a slow machine.",
)
@click.option(
    "--file-timeout",
    type=click.IntRange(min=0),
    metavar="SECONDS",
    default=0,
    show_default=True,
    help="Per-file Opengrep time limit in seconds (0 disables it).",
)
@click.option(
    "--crossfile/--no-crossfile",
    "use_crossfile",
    default=True,
    help="Follow taint across function calls and files (on by default). "
    "--no-crossfile runs in-file, model, and dependency checks only.",
)
@click.option("--no-cache", is_flag=True, help="Ignore saved results and redo everything.")
def scan(
    path: Path,
    fmt: str,
    output: Path | None,
    fail_on: str | None,
    python: Path | None,
    no_cache: bool,
    jobs: int,
    timeout: int,
    file_timeout: int,
    use_crossfile: bool,
    base: str | None,
    sca: bool,
    authz: bool,
    more_checks: bool,
    exclude: tuple[str, ...],
):
    """Scan a folder (or one file) for security problems."""
    crossfile.set_parallel_runs(jobs)
    opengrep.set_file_timeout(file_timeout)
    changes = None
    if base is not None:
        try:
            changes = diff.changed_lines(path, base)
        except diff.DiffError as exc:
            _fail(str(exc))
    try:
        result = run_scan(
            path,
            load_rules(opt_in=more_checks),
            python,
            timeout=timeout,
            cache=not no_cache,
            sca=sca,
            authz=authz,
            exclude=exclude,
            use_crossfile=use_crossfile,
            file_timeout=file_timeout,
        )
    except (opengrep.OpengrepError, ValueError) as exc:
        _fail(str(exc))
    except Exception as exc:  # a bug in Rowan: exit 2 (error), never 1 (a --fail-on match)
        traceback.print_exc()
        _fail(
            f"internal error, please report it with the traceback above: {type(exc).__name__}: {exc}"
        )

    notes = []
    if exclude:
        notes.append(f"Excluded by --exclude: {', '.join(exclude)}")
    if not use_crossfile:
        notes.append(
            "Cross-file analysis disabled (--no-crossfile): in-file, model, and dependency checks only"
        )
    if not sca and "dependencies" in result.coverage:
        notes.append("dependencies not checked for known CVEs; --sca checks them on osv.dev")
    if changes is not None:
        # The whole repo is scanned, since flows need context; only findings are filtered.
        kept = [f for f in result.findings if diff.touches(f, changes)]
        result = ScanResult(**{**dict(result), "findings": kept})
        notes.append(
            f"coverage is for the whole repo; findings filtered to {len(changes)} changed files"
        )
    text = _render(result, fmt, "\n".join(notes) or None)
    if output is None:
        click.echo(text, nl=False)
    else:
        try:
            output.write_text(text, encoding="utf-8", newline="")
        except OSError as exc:
            _fail(f"cannot write {output}: {exc.strerror}")

    # Every source file failed (for example all hit the time limit on a busy machine):
    # the report has no findings because nothing was read, which must not pass as clean.
    source = [cov for lang, cov in result.coverage.items() if lang in opengrep.EXTENSIONS]
    failed = sum(cov.files_failed for cov in source)
    if failed and not any(cov.files_parsed for cov in source):
        _fail(
            f"no file was analyzed: all {failed} failed "
            f"({sum(cov.bounds_hit for cov in source)} at a resource bound such as the time "
            "limit), so the report is not a clean result"
        )
    # A timed-out cross-file run drops a step of the walk, possibly a whole round (issue
    # #121), so findings through calls may be missing. Said on stderr in every format.
    timed_out = sum(cov.runs_timed_out for cov in source)
    if timed_out:
        click.echo(
            f"rowan: warning: {timed_out} cross-file runs hit the time limit or failed, so findings "
            "through calls may be missing; a faster or less busy machine may finish them",
            err=True,
        )
    if fail_on and any(f.severity >= Severity(fail_on) for f in result.findings):
        sys.exit(1)


@main.command(
    "check-model",
    short_help="Check an AI model file for hidden code.",
    epilog="\b\nExample:\n  rowan check-model model.pt",
)
@click.argument("file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-f", "--format", "fmt", type=click.Choice(["json", "sarif", "text"]), default="text")
@click.option("-o", "--output", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--fail-on", type=click.Choice(FAIL_ON), help="Exit 1 on a finding this severe.")
def check_model(file: Path, fmt: str, output: Path | None, fail_on: str | None):
    """Check one AI model file for hidden code, without loading it (pickle, PyTorch,
    safetensors, GGUF, ONNX, Keras and more)."""
    try:
        result = models.check_model(file)
    except OSError as exc:
        _fail(f"cannot read {file}: {exc.strerror}")

    text = _render(result, fmt)
    if output is None:
        click.echo(text, nl=False)
    else:
        try:
            output.write_text(text, encoding="utf-8", newline="")
        except OSError as exc:
            _fail(f"cannot write {output}: {exc.strerror}")

    if fail_on and any(f.severity >= Severity(fail_on) for f in result.findings):
        sys.exit(1)


@main.command("install-engine", short_help="Download the scan engine (needed once).")
@click.option(
    "--prefix",
    type=click.Path(path_type=Path),
    default=None,
    help="Install prefix (binary placed in <prefix>/bin). Defaults to Rowan's private engine "
    "directory (~/.local/share/rowan/engines/opengrep/<version>)",
)
@click.option(
    "--version",
    default=None,
    help="Release tag (default: the pinned one, verified by a built-in hash). Other tags, or "
    "'latest', need cosign",
)
@click.option(
    "--allow-unverified",
    is_flag=True,
    help="Install even if cosign or the release's signature assets are unavailable. "
    "NOT recommended.",
)
def install_engine(prefix: Path | None, version: str | None, allow_unverified: bool):
    """Download the scan engine (Opengrep). Needed once.

    The download is checked against a fingerprint built into Rowan. Another version
    (--version) needs cosign to check its signature."""
    from rowan2.install_opengrep import install

    try:
        install(
            prefix,
            require_signature=not allow_unverified,
            version=version,
        )
    except Exception as exc:
        _fail(str(exc))


@main.command("self-test", short_help="Check that Rowan is set up correctly.")
def self_test():
    """Check that Rowan is set up: three [OK] lines mean it is ready."""
    ok = True

    def report(passed: bool, name: str, reason: str = "") -> None:
        nonlocal ok
        ok = ok and passed
        click.echo(f"[OK] {name}" if passed else f"[FAIL] {name}: {reason}")

    try:
        ruleset = load_rules()
        report(True, "rules load")
    except ValueError as exc:
        ruleset = None
        report(False, "rules load", _one_line(exc))

    binary, error = opengrep.locate_opengrep()
    report(binary is not None, "opengrep found", error)

    if ruleset is None or binary is None:
        report(False, "known bug found", "skipped, needs the rules and Opengrep")
    else:
        with tempfile.TemporaryDirectory(prefix="rowan2_selftest_") as tmp:
            Path(tmp, "app.py").write_text(SELF_TEST_SNIPPET, encoding="utf-8")
            try:
                n = len(opengrep.scan(Path(tmp), ruleset).findings)
                report(n == 1, "known bug found", f"expected 1 finding, got {n}")
            except opengrep.OpengrepError as exc:
                report(False, "known bug found", _one_line(exc))

    sys.exit(0 if ok else 1)
