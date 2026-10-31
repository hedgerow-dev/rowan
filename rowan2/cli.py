"""CLI for Rowan v2. A thin shell over rowan2.scan.scan and the schema's
output formats; no analysis happens here."""

import json
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

import click

from rowan2 import __version__, crossfile, diff, models, opengrep
from rowan2.rules import load_rules
from rowan2.scan import scan as run_scan
from rowan2.schema import ScanResult, Severity, to_canonical_json, to_sarif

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


def _text(result: ScanResult, note: str | None = None) -> str:
    lines = []
    for f in result.findings:
        source = f.source_kind.value if f.source_kind else "none"
        lines.append(
            f"{f.severity.value.upper():8} {f.rule}  {f.sink.file}:{f.sink.line}"
            f"  source={source}  assumptions={len(f.assumptions)}"
        )
    if lines:
        lines.append("")
    lines.append("Coverage:")
    for lang, cov in result.coverage.items():
        lines.append(
            f"  {lang}: {cov.files_parsed} parsed, {cov.files_failed} failed or skipped, "
            f"{cov.bounds_hit} hit a resource bound, "
            f"{cov.calls_unresolved} calls not followed across files"
        )
        lines.extend(f"    not analyzed: {path}" for path in cov.failed_files)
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
            f" {skipped}, and top-level {top}."
        )
    if note:
        lines.append(note)
    lines.append(f"{len(result.findings)} findings" if result.findings else "No findings")
    return "\n".join(lines) + "\n"


def _render(result: ScanResult, fmt: str, note: str | None = None) -> str:
    if fmt == "json":
        return to_canonical_json(result)
    if fmt == "sarif":
        return json.dumps(to_sarif(result), sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    return _text(result, note)


@click.group()
@click.version_option(__version__, prog_name="rowan")
def main():
    """Rowan v2: deterministic evidence for AI and agent code."""


@main.command()
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option("-f", "--format", "fmt", type=click.Choice(["json", "sarif", "text"]), default="text")
@click.option("-o", "--output", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--fail-on", type=click.Choice(FAIL_ON), help="Exit 1 on a finding this severe.")
@click.option(
    "--python",
    "python",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help=(
        "The project's Python interpreter, so calls into its dependencies resolve. "
        "The resolver runs it, so only pass an interpreter you trust."
    ),
)
@click.option("--no-cache", is_flag=True, help="Resolve every call again; ignore the cache.")
@click.option(
    "--jobs",
    type=click.IntRange(min=1),
    default=6,
    show_default=True,
    help=(
        "Cores, and Opengrep runs at once, a scan may use (default 6, about "
        "1 GB per run on a large repo; lower it on small runners). No adaptive "
        "cap: a machine-derived default would make scan cost vary by host."
    ),
)
@click.option(
    "--diff",
    "base",
    metavar="BASE",
    help="Report only findings whose flow touches a line changed since git ref BASE.",
)
@click.option(
    "--sca",
    is_flag=True,
    help=(
        "Check dependency manifests and lockfiles for known CVEs. This sends package "
        "names and versions to osv.dev. Off by default: without it, nothing goes over "
        "the network and dependencies are listed as not analyzed."
    ),
)
@click.option(
    "--authz",
    is_flag=True,
    help=(
        "Also report Go gin, FastAPI and Flask routes marked admin or internal that "
        "any logged-in user can call (CWE-862). Pattern-only, so medium at most."
    ),
)
@click.option(
    "--exclude",
    "exclude",
    multiple=True,
    metavar="GLOB",
    help=(
        "Leave out paths matching GLOB (repeatable): the repo-relative path or a "
        "directory on it, so `tests`, `*_pb2.py` or `src/gen/*`."
    ),
)
def scan(
    path: Path,
    fmt: str,
    output: Path | None,
    fail_on: str | None,
    python: Path | None,
    no_cache: bool,
    jobs: int,
    base: str | None,
    sca: bool,
    authz: bool,
    exclude: tuple[str, ...],
):
    """Scan PATH (a file or directory)."""
    crossfile.set_parallel_runs(jobs)
    changes = None
    if base is not None:
        try:
            changes = diff.changed_lines(path, base)
        except diff.DiffError as exc:
            _fail(str(exc))
    try:
        result = run_scan(
            path,
            load_rules(),
            python,
            cache=not no_cache,
            sca=sca,
            authz=authz,
            exclude=exclude,
        )
    except (opengrep.OpengrepError, ValueError) as exc:
        _fail(str(exc))

    notes = []
    if exclude:
        notes.append(f"Excluded by --exclude: {', '.join(exclude)}")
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

    if fail_on and any(f.severity >= Severity(fail_on) for f in result.findings):
        sys.exit(1)


@main.command("check-model")
@click.argument("file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("-f", "--format", "fmt", type=click.Choice(["json", "sarif", "text"]), default="text")
@click.option("-o", "--output", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--fail-on", type=click.Choice(FAIL_ON), help="Exit 1 on a finding this severe.")
def check_model(file: Path, fmt: str, output: Path | None, fail_on: str | None):
    """Check one model FILE (pickle, PyTorch, safetensors, GGUF, ONNX, Keras and more)
    without loading it."""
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


@main.command("install-engine")
@click.option(
    "--prefix",
    type=click.Path(path_type=Path),
    default=None,
    help="Install prefix (binary placed in <prefix>/bin). Defaults to ~/.local",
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
    """Download and install the Opengrep taint-analysis engine.

    The default version is checked against a SHA-256 built into Rowan, so no extra
    tool is needed. Any other version needs cosign for signature verification; pass
    --allow-unverified only if you accept that risk."""
    from rowan2.install_opengrep import install

    try:
        install(
            prefix or Path.home() / ".local",
            require_signature=not allow_unverified,
            version=version,
        )
    except Exception as exc:
        _fail(str(exc))


@main.command("self-test")
def self_test():
    """Check that the rules load, Opengrep is found, and a known bug is found."""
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

    binary = opengrep.find_opengrep()
    report(binary is not None, "opengrep found", "not found; run `rowan install-engine`")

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
