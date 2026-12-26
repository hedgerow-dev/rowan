"""Run Opengrep with the generated taint rules and convert its results into
rowan2.schema findings.

Engine quirks this module works around, learned in v1 (rowan/taint/
opengrep_adapter.py) and re-checked against Opengrep 2.1:

* Without --dataflow-traces the JSON has no source or propagation steps.
* `paths.scanned` also lists files Opengrep then skipped (too large, or a
  parse failure); only --verbose adds `paths.skipped`, so it is always on.
* Opengrep's Python parser recovers from many syntax errors without
  reporting them, so a file can be partly analyzed and still not be listed
  as failed. Only the errors it does report can be surfaced here.
* Its default per-rule timeouts are wall-clock based and make results vary
  with machine load, so they are turned off; the subprocess timeout is the
  safety net.
* Its built-in ignore list (tests/, test/ and more) and a repo's own .semgrepignore
  list files under `paths.skipped` even when they were named on the command line,
  and it analyzes them anyway. That made a third of langflow look unscanned.
  discover() alone picks the files, so ignore files are turned off; the flag is
  marked internal, and if a release drops it the run fails loudly.
* Rule files are read in the locale's encoding, so the child gets C.UTF-8.
* --taint-intrafile is off: on `self.m(a, b)` it binds argument i to parameter i
  counting `self`, so every argument lands one parameter off. Calls between
  functions are followed by rowan2.crossfile instead, same file included.
"""

import ast
import contextlib
import fnmatch
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from rowan2 import __version__
from rowan2.install_opengrep import _probe_binary, clean_env, locate_opengrep
from rowan2.rules import OPENGREP_LANGUAGES, BugClass, Check, RuleSet, _NoAliasDumper, generate
from rowan2.schema import (
    Assumption,
    EvidenceTier,
    Finding,
    FlowStep,
    LanguageCoverage,
    ScanResult,
    SourceKind,
    StepKind,
    hash_inputs,
)

EXTENSIONS = {
    "python": (".py",),
    "typescript": (".ts", ".tsx", ".mts", ".cts"),
    "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "go": (".go",),
    "java": (".java",),
    "kotlin": (".kt", ".kts"),
}
_JS_TS = EXTENSIONS["typescript"] + EXTENSIONS["javascript"]
_ALL_SOURCE_EXTS = tuple(ext for exts in EXTENSIONS.values() for ext in exts)
_TS_DECL_EXTS = (".d.ts", ".d.mts", ".d.cts")
# A JS or TS file whose lines average more than this many bytes is a minified bundle.
MINIFIED_LINE_BYTES = 1000
# Go's marker for a generated file (go help generate), on a line of its own before the
# package clause.
_GO_GENERATED = re.compile(rb"^// Code generated .* DO NOT EDIT\.\r?$", re.MULTILINE)
# A Java type annotated @Generated (javax.annotation, its processing package, or
# jakarta.annotation), as annotation processors and code generators mark their output.
_JAVA_GENERATED = re.compile(
    rb"@(?:(?:javax\.annotation\.(?:processing\.)?|jakarta\.annotation\.)?Generated)\b"
)
# The keyword of a Java type declaration, which a @Generated must precede.
_JAVA_TYPE = re.compile(rb"(?:^|\s)(?:class|interface|enum|record|@interface)(?:\s|$)")
SKIP_DIRS = frozenset({"node_modules", "site-packages", "__pycache__"})
# Build output, skipped at the scan root only: a source package may be named build.
ROOT_SKIP_DIRS = frozenset({"build", "dist"})
# File paths per Opengrep run: the list goes on the command line, and ARG_MAX is 1 MiB on
# macOS and can be as low as 128 KiB on Linux. Runs are independent (no inter-file
# analysis), so splitting the list does not change the results.
ARGV_BYTES = 100_000
# Files per in-file run, too: a run that hits the time limit loses all of its files, so a
# whole repo in one run went unanalyzed for one slow stretch. Each run costs a few seconds
# of startup from the same time limit, so the cap is not lower.
MAX_BATCH_FILES = 200
MAX_TARGET_BYTES = 1_000_000
# A Python file whose syntax tree nests deeper is not analyzed (_too_deep).
MAX_AST_DEPTH = 200
MAX_MEMORY_MIB = 4096
# Error types and skip reasons that mean a resource bound, not bad input.
BOUND_ERRORS = frozenset({"Timeout", "OutOfMemory", "Out of memory"})
BOUND_SKIPS = frozenset({"exceeded_size_limit"})


class OpengrepError(RuntimeError):
    """Opengrep is missing, failed, or produced output that cannot be trusted."""


class OpengrepRunError(OpengrepError):
    """One run gave no usable result: an exit code that is never a result, or output
    that is not a result object (seen as exit 0 with nothing usable on a busy host).
    Unlike rejected rules, this says nothing about the rules, so a cross-file walk
    drops the run as it drops one that timed out."""


def find_opengrep() -> str | None:
    """Return the first compatible Opengrep 2.x binary, or None."""
    return locate_opengrep()[0]


def require_opengrep() -> str:
    """Return the first compatible Opengrep 2.x binary, or raise OpengrepError."""
    binary, error = locate_opengrep()
    if binary is None:
        raise OpengrepError(error)
    return binary


_EXCLUDE: tuple[str, ...] = ()  # the --exclude globs of the scan running


@contextlib.contextmanager
def excluding(patterns):
    """Within this, discover() and the manifest and model walks (rowan2.deps,
    rowan2.models) leave out every path an exclude glob matches (is_excluded). A
    leading ./ or trailing / is dropped, so ./tests/ means tests."""
    global _EXCLUDE
    old, _EXCLUDE = _EXCLUDE, tuple(p.removeprefix("./").rstrip("/") for p in patterns)
    try:
        yield
    finally:
        _EXCLUDE = old


def is_excluded(rel: str) -> bool:
    """Whether an exclude glob matches the repo-relative path or a directory on it, so
    `tests` leaves out tests/a.py, `*_pb2.py` any generated file and `src/gen/*` one
    tree. fnmatch's * also matches /, so `*/tests` is a tests directory at any depth."""
    if not _EXCLUDE:
        return False
    parts = rel.split("/")
    prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    return any(fnmatch.fnmatchcase(p, glob) for p in prefixes for glob in _EXCLUDE)


def discover(target: Path, languages: set[str]) -> tuple[Path, list[str]]:
    """Return the scan root and the sorted repo-relative POSIX paths to scan.

    Symlinks, dot-directories (.git, .venv), virtualenvs under any name (a directory
    holding pyvenv.cfg), top-level build output, vendored trees and excluded paths
    (is_excluded) are skipped. A Go vendor/ directory is skipped only beside a go.mod,
    which is what makes it one.
    """
    exts = tuple(ext for lang in sorted(languages) for ext in EXTENSIONS[lang])
    if target.is_file():
        return target.parent, [target.name]
    return target, walk(target, exts)


def _package_root_dirs(target: Path) -> set[str]:
    """Top-level build/dist directories referenced by package.json entrypoints."""
    pkg = target / "package.json"
    if not regular_file(pkg, target):
        return set()
    data = read_source(pkg, target)
    if data is None:
        return set()
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return set()
    if not isinstance(doc, dict):
        return set()

    entries: list[str] = []

    def collect(val: Any, depth: int = 0) -> None:
        if depth > 10:
            return
        if isinstance(val, str):
            entries.append(val)
        elif isinstance(val, list):
            for item in val:
                collect(item, depth + 1)
        elif isinstance(val, dict):
            for key, item in val.items():
                if key == "types":
                    continue
                collect(item, depth + 1)

    for key in ("main", "module", "browser"):
        if isinstance(doc.get(key), str):
            entries.append(doc[key])
    bin_field = doc.get("bin")
    if isinstance(bin_field, str):
        entries.append(bin_field)
    elif isinstance(bin_field, dict):
        for item in bin_field.values():
            if isinstance(item, str):
                entries.append(item)
    if "exports" in doc:
        collect(doc["exports"])

    out: set[str] = set()
    for entry in entries:
        cleaned = entry
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        cleaned = cleaned.lstrip("/")
        if not cleaned or cleaned.startswith(".."):
            continue
        seg = cleaned.split("/", 1)[0]
        if seg in ROOT_SKIP_DIRS:
            out.add(seg)
    return out


def root_skip_dirs(target: Path) -> frozenset[str]:
    """Return top-level build output directories to skip for target.

    Independent of requested language extensions and --exclude so discover(),
    sources(), deps, models, and every resolver agree on which files exist.
    Unpacked npm packages often ship only dist/ or build/ (sometimes beside a
    root/bin JS shim referenced with package.json); when no source tree exists
    outside them, do not skip them.
    """
    has_root_build = False
    for d in ROOT_SKIP_DIRS:
        candidate = target / d
        try:
            if candidate.is_dir() and not candidate.is_symlink():
                has_root_build = True
                break
        except OSError:
            continue
    if not has_root_build:
        return ROOT_SKIP_DIRS
    has_any_source = False
    for dirpath, dirnames, filenames in os.walk(target):
        here = Path(dirpath)
        skip = SKIP_DIRS | ROOT_SKIP_DIRS if here == target else SKIP_DIRS
        dirnames[:] = [
            d
            for d in dirnames
            if not (
                d.startswith(".")
                or d in skip
                or os.path.exists(here / d / "pyvenv.cfg")
                or (d == "vendor" and (here / "go.mod").is_file())
            )
        ]
        for name in filenames:
            if (
                name.startswith(".")
                or not name.endswith(_ALL_SOURCE_EXTS)
                or name.endswith(_TS_DECL_EXTS)
            ):
                continue
            path = here / name
            if not (path.is_file() and not path.is_symlink()):
                continue
            rel = path.relative_to(target).as_posix()
            has_any_source = True
            top = rel.split("/", 1)[0] if "/" in rel else ""
            if name.endswith(EXTENSIONS["typescript"]) or (top and top != "bin"):
                return ROOT_SKIP_DIRS
    if not has_any_source:
        with_source: set[str] = set()
        for d in ROOT_SKIP_DIRS:
            sub = target / d
            try:
                if not (sub.is_dir() and not sub.is_symlink()):
                    continue
            except OSError:
                continue
            found = False
            for dirpath, dirnames, filenames in os.walk(sub):
                here = Path(dirpath)
                dirnames[:] = [
                    x
                    for x in dirnames
                    if not (
                        x.startswith(".")
                        or x in SKIP_DIRS
                        or os.path.exists(here / x / "pyvenv.cfg")
                        or (x == "vendor" and (here / "go.mod").is_file())
                    )
                ]
                for name in filenames:
                    if (
                        name.startswith(".")
                        or not name.endswith(_ALL_SOURCE_EXTS)
                        or name.endswith(_TS_DECL_EXTS)
                    ):
                        continue
                    path = here / name
                    if path.is_file() and not path.is_symlink():
                        found = True
                        break
                if found:
                    with_source.add(d)
                    break
        return ROOT_SKIP_DIRS - with_source
    pkg_dirs = _package_root_dirs(target)
    if pkg_dirs:
        return ROOT_SKIP_DIRS - pkg_dirs
    return ROOT_SKIP_DIRS


def walk(target: Path, exts: tuple[str, ...]) -> list[str]:
    """The sorted repo-relative paths under a directory with these endings, skipping
    what discover() skips."""
    root_skip = root_skip_dirs(target)
    files = []
    for dirpath, dirnames, filenames in os.walk(target):  # does not follow symlinks
        here = Path(dirpath)
        skip = SKIP_DIRS | root_skip if here == target else SKIP_DIRS
        dirnames[:] = [
            d
            for d in dirnames
            if not (
                d.startswith(".")
                or d in skip
                or os.path.exists(here / d / "pyvenv.cfg")  # Path.exists can raise
                or (d == "vendor" and (here / "go.mod").is_file())
                or is_excluded((here / d).relative_to(target).as_posix())
            )
        ]
        for name in filenames:
            path = here / name
            if name.startswith(".") or not name.endswith(exts):
                continue
            rel = path.relative_to(target).as_posix()
            if is_excluded(rel):
                continue
            if path.is_file() and not path.is_symlink():
                files.append(rel)
    return sorted(files)


def excluded(root: Path, files: list[str]) -> dict[str, bool]:
    """The files of discover()'s list that no layer analyzes, each mapped to whether a
    resource bound is why: a minified bundle or a generated Go or Java file is not
    source (False), a file over MAX_TARGET_BYTES or nested past MAX_AST_DEPTH is a
    bound (True). The in-file scan lists them as not analyzed; every other layer
    leaves them out (sources). This is the one place that decides, so the layers
    cannot disagree about a file."""
    out = {}
    for rel in files:
        path = root / rel
        if (
            (rel.endswith(_JS_TS) and _minified(path))
            or (rel.endswith(".go") and _generated_go(path))
            or (rel.endswith(".java") and _generated_java(root, rel))
        ):
            out[rel] = False
        elif path.stat().st_size > MAX_TARGET_BYTES or (
            rel.endswith(".py") and _deep_python(path, root)
        ):
            out[rel] = True
    return out


def sources(root: Path, languages: set[str]) -> list[str]:
    """discover()'s files in a directory less the excluded() ones: the files the
    cross-file layer, the stores and the resolvers read."""
    files = discover(root, languages)[1]
    skip = excluded(root, files)
    return [f for f in files if f not in skip]


def regular_file(path: Path, root: Path | None = None) -> bool:
    """True for a regular file that is no symlink and, given root, lies inside root
    with no symlink on the way. Rowan reads no other file from a scanned repo: one can
    hold a symlink to /dev/zero, a FIFO that blocks the read, or a link out of the repo."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return False
        if root is None:
            return True
        return Path(os.path.realpath(path)) == Path(os.path.realpath(root)) / path.relative_to(root)
    except (OSError, ValueError):  # ValueError: path is not under root
        return False


def read_source(path: Path, root: Path | None = None) -> bytes | None:
    """The bytes of a file to analyze, or None when it is not a regular_file() or is
    over MAX_TARGET_BYTES. Opengrep skips such a file too, so it is already listed as
    not analyzed."""
    if not regular_file(path, root):
        return None
    try:
        if path.stat().st_size > MAX_TARGET_BYTES:
            return None
        with path.open("rb") as f:
            data = f.read(MAX_TARGET_BYTES + 1)  # bounded: the file may grow after stat
    except OSError:
        return None
    return data if len(data) <= MAX_TARGET_BYTES else None


# Python 3.14 (PEP 758) allows `except A, B:` without parentheses. On an older
# interpreter such a file would not parse at all, so it is read as `except(A, B):`: the
# space after `except` becomes the `(`, so every column stays as written but those
# after the colon on that line, which move one to the right.
_BARE_EXCEPT = re.compile(r"^([ \t]*except\*?) (?![(\s])([^\n:#]*,[^\n:#]*?)([ \t]*):", re.M)
_BARE_EXCEPT_B = re.compile(_BARE_EXCEPT.pattern.encode(), re.M)


def parse_python(source: str | bytes, mode: str = "exec") -> ast.AST | None:
    """The syntax tree, or None when it does not parse (bad syntax, a null byte) or
    nests too deep: past what CPython's parser holds (RecursionError, or MemoryError
    when its parser stack overflows), or past MAX_AST_DEPTH. Before Python 3.14, a file
    that parses only with PEP 758's unparenthesized except lists is read with them
    parenthesized (_BARE_EXCEPT)."""
    try:
        tree = ast.parse(source, mode=mode)
    except SyntaxError:
        tree = _parse_pep_758(source, mode)
        if tree is None:
            return None
    except (ValueError, RecursionError, MemoryError):
        return None
    return tree if not _too_deep(tree) else None


def _parse_pep_758(source: str | bytes, mode: str) -> ast.AST | None:
    if sys.version_info >= (3, 14):
        return None
    if isinstance(source, bytes):
        fixed = _BARE_EXCEPT_B.sub(rb"\1(\2)\3:", source)
    else:
        fixed = _BARE_EXCEPT.sub(r"\1(\2)\3:", source)
    if fixed == source:
        return None
    try:
        return ast.parse(fixed, mode=mode)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _too_deep(tree: ast.AST) -> bool:
    """Nested past MAX_AST_DEPTH: the cross-file layer and the guard check walk syntax
    trees recursively, and Python's recursion limit would stop that walk midway."""
    stack = [(tree, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_AST_DEPTH:
            return True
        stack.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    return False


_BRACKETS = re.compile(rb"[()\[\]{}]")


def _is_depth_failure(data: bytes) -> bool:
    """True only when parsing fails due to nesting depth, never for ordinary SyntaxError."""
    try:
        tree = ast.parse(data)
    except SyntaxError:
        tree = _parse_pep_758(data, "exec")
        if tree is None:
            return False
    except (RecursionError, MemoryError):
        return True
    except ValueError:
        return False
    return _too_deep(tree)


def _deep_python(path: Path, root: Path | None = None) -> bool:
    """True when a Python file nests past MAX_AST_DEPTH and fails parsing for depth."""
    data = read_source(path, root)
    if data is None:
        return False
    if data.count(b"(") + data.count(b"[") + data.count(b"{") <= MAX_AST_DEPTH:
        return False
    depth = 0
    deep = False
    for m in _BRACKETS.finditer(data):
        if m.group(0) in (b"(", b"[", b"{"):
            depth += 1
            if depth > MAX_AST_DEPTH:
                deep = True
                break
        elif depth:
            depth -= 1
    return deep and _is_depth_failure(data)


def _strip_inline_sourcemap(data: bytes) -> bytes:
    """Drop a standalone trailing inline data-URI sourceMappingURL comment line in O(N) time."""
    idx = data.rfind(b"sourceMappingURL=data:")
    if idx == -1:
        return data
    line_start = max(data.rfind(b"\n", 0, idx), data.rfind(b"\r", 0, idx))
    prefix = data[line_start + 1 : idx].strip()
    if prefix not in (b"//#", b"//@", b"/*#", b"/*@"):
        return data
    m = _LINE_BREAK.search(data, idx)
    if m is not None:
        return data[: line_start + 1] + data[m.end() :]
    if line_start == -1:
        return b""
    if line_start > 0 and data[line_start - 1 : line_start + 1] == b"\r\n":
        return data[: line_start - 1]
    return data[:line_start]


def _minified(path: Path) -> bool:
    """A minified bundle: *.min.js and the like, or lines averaging over
    MINIFIED_LINE_BYTES. Not source, so not analyzed, and reported as such."""
    if ".min" in path.suffixes:
        return True
    data = read_source(path)
    if data is None:
        return False  # excluded() reports it as too large, without reading it
    body = _strip_inline_sourcemap(data)
    lines = len(_LINE_BREAK.findall(body)) + 1  # JavaScript ends a line at a bare \r too
    return len(body) / lines > MINIFIED_LINE_BYTES


# Languages that end a line at a bare \r, which Opengrep does not: Opengrep gets their
# files with each bare \r as \n (_run). Go treats \r as a space, so its files are left.
_CR_ENDS_LINES = (*EXTENSIONS["python"], *_JS_TS, ".java", ".kt", ".kts")
_LINE_BREAK = re.compile(rb"\r\n|\r|\n")
_BARE_CR = re.compile(rb"\r(?!\n)")


def _bare_cr(path: Path) -> bool:
    """A file with a bare \\r, in a language that ends a line there."""
    if not str(path).endswith(_CR_ENDS_LINES):
        return False
    data = read_source(path)
    return data is not None and _BARE_CR.search(data) is not None


def _generated_go(path: Path) -> bool:
    """A Go file marked `// Code generated ... DO NOT EDIT.` before its package clause.
    Machine output, so not analyzed, and reported as such."""
    data = read_source(path)
    if data is None:
        return False  # excluded() reports it as too large, without reading it
    head = (b"\n" + data).split(b"\npackage ", 1)[0]
    return _GO_GENERATED.search(head) is not None


def _generated_java(root: Path, rel: str) -> bool:
    """Java a build wrote: under a Maven target/ directory (one beside a pom.xml, since
    a source package may be named target) or a Gradle build/generated/ directory, or a
    file whose top-level type is annotated @Generated. Not source, so not analyzed, and
    reported as such."""
    parts = rel.split("/")[:-1]
    for i, part in enumerate(parts):
        if part == "target" and (root.joinpath(*parts[:i]) / "pom.xml").is_file():
            return True
        if part == "build" and parts[i + 1 : i + 2] == ["generated"]:
            return True
    data = read_source(root / rel, root)
    if data is None:
        return False  # excluded() reports it as too large, without reading it
    # One pass over the lines up to the first type declaration: a @Generated counts
    # only there, among the annotations and modifiers before its keyword.
    generated = False
    in_comment = False
    for line in data.split(b"\n"):
        line = line.strip()
        if in_comment:
            in_comment = b"*/" not in line
            continue
        if line.startswith(b"/*"):
            in_comment = b"*/" not in line[2:]
            continue
        if not line or line.startswith(b"//"):
            continue
        keyword = _JAVA_TYPE.search(line)
        if keyword:
            return generated or _JAVA_GENERATED.search(line, 0, keyword.start()) is not None
        generated = generated or _JAVA_GENERATED.search(line) is not None
    return False


def _batches(files: list[str], max_files: int | None = None) -> list[list[str]]:
    """Consecutive runs of `files` whose paths fit in ARGV_BYTES, max_files at most."""
    batches: list[list[str]] = []
    size = 0
    for f in files:
        n = len(f.encode("utf-8")) + 1
        if not batches or size + n > ARGV_BYTES or len(batches[-1]) == max_files:
            batches.append([])
            size = 0
        batches[-1].append(f)
        size += n
    return batches


def _run(
    binary: str, rules_file: Path, root: Path, files: list[str], timeout: float, jobs: int
) -> dict:
    """One Opengrep run over files (repo-relative). A file with a bare \\r line ending
    (_bare_cr) is run from a copy, under the same relative path, with each bare \\r as
    \\n: Opengrep ends lines at \\n only, and in taint mode drops a Python file it then
    cannot parse with no error (issue #61). The copy has the same bytes at the same
    offsets, and its lines are the ones the language counts, so the results merge as
    they are."""
    bare = [f for f in files if _bare_cr(root / f)]
    if not bare:
        return _run_once(binary, rules_file, root, files, timeout, jobs)
    deadline = time.monotonic() + timeout
    rest = [f for f in files if f not in set(bare)]
    out = (
        _run_once(binary, rules_file, root, rest, timeout, jobs)
        if rest
        else {"results": [], "errors": [], "paths": {"scanned": [], "skipped": []}}
    )
    with tempfile.TemporaryDirectory(prefix="rowan2_cr_") as tmp:
        copied = []
        for rel in bare:
            data = read_source(root / rel, root)
            if data is None:
                continue  # never scanned, so listed as not analyzed
            dest = Path(tmp) / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(_BARE_CR.sub(b"\n", data))
            copied.append(rel)
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired(binary, timeout)
        more = _run_once(binary, rules_file, Path(tmp), copied, left, jobs) if copied else {}
    paths, more_paths = out.setdefault("paths", {}), more.get("paths", {})
    for key in ("scanned", "skipped"):
        paths[key] = [*paths.get(key, []), *more_paths.get(key, [])]
    out["results"] = [*out.get("results", []), *more.get("results", [])]
    out["errors"] = [*out.get("errors", []), *more.get("errors", [])]
    return out


_FILE_TIMEOUT: int = 0


def set_file_timeout(seconds: int) -> None:
    """Set the per-file Opengrep timeout in seconds (0 disables it)."""
    if seconds < 0:
        raise ValueError(f"file timeout must be non-negative, got {seconds}")
    global _FILE_TIMEOUT
    _FILE_TIMEOUT = seconds


def _run_once(
    binary: str, rules_file: Path, root: Path, files: list[str], timeout: float, jobs: int
) -> dict:
    args = [
        binary,
        "scan",
        "--config",
        str(rules_file),
        "--json",
        "--verbose",
        "--dataflow-traces",
        "--no-git-ignore",
        "--x-ignore-semgrepignore-files",
        "--timeout",
        str(_FILE_TIMEOUT),
        "--timeout-threshold",
        "3" if _FILE_TIMEOUT > 0 else "0",
        "--max-memory",
        str(MAX_MEMORY_MIB),
        "--max-target-bytes",
        str(MAX_TARGET_BYTES),
        # Opengrep's own default is every core, so runs side by side (crossfile) or
        # scans side by side would each take the whole machine.
        "-j",
        str(jobs),
        "--",
        *files,
    ]
    env = clean_env()
    # A private TMPDIR, removed when the run ends however it ends: Opengrep removes its
    # semgrep-* folders only on a clean exit, so runs killed at the time limit left them,
    # and on a host with a small RAM /tmp thousands of them filled it.
    with tempfile.TemporaryDirectory(prefix="rowan2_og_", ignore_cleanup_errors=True) as tmp:
        env.update(TMPDIR=tmp, TMP=tmp, TEMP=tmp)
        # List-form argv, no shell; the binary comes from find_opengrep.
        # The child gets its own process group (POSIX), so a timeout kills the
        # whole group: subprocess.run would kill only the direct child, and
        # Opengrep's workers would outlive the scan. On Windows there is no
        # equivalent here, so only the direct child is killed there; the
        # timeout is still honoured, but workers may survive (documented limit).
        proc = subprocess.Popen(  # noqa: S603
            args,
            cwd=root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=os.name != "nt",
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name != "nt":
                # Already gone, or not our group: fall through to the wait below.
                with contextlib.suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
            proc.communicate()
            raise
    try:
        out = json.loads(stdout)
    except json.JSONDecodeError:
        out = None
    # 0 is clean, 1 means findings, 2 can still carry a usable partial result.
    if proc.returncode not in (0, 1, 2) or not isinstance(out, dict):
        raise OpengrepRunError(f"opengrep exited {proc.returncode}: {stderr.strip()[-500:]}")
    rule_errors = [e for e in out.get("errors", []) if not e.get("path")]
    if rule_errors:
        raise OpengrepError(f"opengrep rejected the rules: {rule_errors[0].get('message')}")
    return out


def _version(binary: str) -> str:
    probe = _probe_binary(binary)
    return probe.version or "unknown"


def _is_expression(text: bytes) -> bool:
    try:
        ast.parse(text.strip(), mode="eval")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return True


def repair_py_span(
    root: Path, loc: dict, texts: dict[str, bytes], done: dict
) -> tuple[str, int, int]:
    """(file, start, end) of a Python trace location, with its parentheses made whole.

    In Python, Opengrep's trace leaves out a parenthesis the expression begins or
    ends with: it gives `x or "").strip()` for `(x or "").strip()` and `"-" * (n` for
    `"-" * (n)`. A search result keeps it, and so do syntax trees, so such a return
    value, argument, or step snippet loses its outer parenthesis. Each unmatched
    parenthesis inside the span is given back its partner just outside it.

    The count below does not know comments or triple quotes, so its answer is taken
    only when the span as given is no expression and the wider one is."""
    path, start, end = key = (loc["path"], loc["start"]["offset"], loc["end"]["offset"])
    if not path.endswith(".py"):
        return key
    if key in done:
        return done[key]
    if path not in texts:
        texts[path] = read_source(root / path, root) or b""
    data = texts[path]
    done[key] = key
    if _is_expression(data[start:end]):
        return key
    opened = closed = 0  # unmatched "(" and ")" inside the span
    quote = None
    i = start
    while i < min(end, len(data)):
        c = data[i : i + 1]
        if quote:
            if c == b"\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in (b"'", b'"'):
            quote = c
        elif c == b"(":
            opened += 1
        elif c == b")":
            opened, closed = (opened - 1, closed) if opened else (0, closed + 1)
        i += 1
    for _ in range(closed):
        k = start - 1
        while k >= 0 and data[k : k + 1].isspace():
            k -= 1
        if k < 0 or data[k : k + 1] != b"(":
            break
        start = k
    for _ in range(opened):
        k = end
        while data[k : k + 1].isspace():
            k += 1
        if data[k : k + 1] != b")":
            break
        end = k + 1
    if (start, end) != key[1:] and _is_expression(data[start:end]):
        done[key] = (path, start, end)
    return done[key]


def _step(
    loc: dict,
    content: str,
    kind: StepKind,
    root: Path | None = None,
    texts: dict[str, bytes] | None = None,
    done: dict | None = None,
) -> FlowStep:
    line = loc["start"]["line"]
    col = loc["start"].get("col")
    snippet = " ".join(content.split())
    if (
        root is not None
        and loc["path"].endswith(".py")
        and "offset" in loc["start"]
        and "offset" in loc["end"]
    ):
        texts = texts if texts is not None else {}
        done = done if done is not None else {}
        path, start, end = repair_py_span(root, loc, texts, done)
        if (start, end) != (loc["start"]["offset"], loc["end"]["offset"]):
            data = texts.get(path, b"")
            snippet = " ".join(data[start:end].decode("utf-8", errors="replace").split())
            line = data.count(b"\n", 0, start) + 1
            last_nl = data.rfind(b"\n", 0, start)
            col = len(data[last_nl + 1 : start].decode("utf-8", errors="replace")) + 1
    return FlowStep(
        file=loc["path"],
        line=line,
        column=col,
        snippet=snippet,
        kind=kind,
    )


_STEP_KINDS = {"source": StepKind.source, "sink": StepKind.sink}


class ParsedTrace(NamedTuple):
    source: dict[str, Any] | None
    sink: dict[str, Any] | None
    steps: list[FlowStep]


def parse_trace(
    nodes: Sequence[dict[str, Any]],
    root: Path | None = None,
    texts: dict[str, bytes] | None = None,
    done: dict | None = None,
) -> ParsedTrace:
    """Flatten Opengrep 2.x's tree-shaped `dataflow_trace` in one pass."""
    origin_loc: dict[str, Any] | None = None
    sink_loc: dict[str, Any] | None = None
    steps: list[FlowStep] = []
    if root is not None:
        texts = texts if texts is not None else {}
        done = done if done is not None else {}

    def walk(items: Sequence[dict[str, Any]]) -> None:
        nonlocal origin_loc, sink_loc
        for node in items:
            kind = node["kind"]
            loc = node["location"]
            if kind == "source" and origin_loc is None:
                origin_loc = loc
            elif kind == "sink" and sink_loc is None:
                sink_loc = loc
            step = _step(
                loc, node["content"], _STEP_KINDS.get(kind, StepKind.propagate), root, texts, done
            )
            children = node.get("children") or ()
            if kind in ("source_in_call", "sink"):
                walk(children)
                steps.append(step)
            else:
                steps.append(step)
                walk(children)

    walk(nodes)
    return ParsedTrace(origin_loc, sink_loc, steps)


def _check_finding(result: dict[str, Any], check: Check) -> Finding:
    """A setting check's result: the matched line, pattern-only, no source."""
    start = result["start"]
    return Finding(
        rule=check.id,
        cwe=check.cwe,
        base_severity=check.base_severity,
        evidence_tier=EvidenceTier.pattern_only,
        flow=[
            FlowStep(
                file=result["path"],
                line=start["line"],
                column=start.get("col"),
                snippet=" ".join(result["extra"]["lines"].split()),
                kind=StepKind.sink,
            )
        ],
        message=" ".join(check.message.split()),
    )


def _finding(
    result: dict[str, Any],
    rules: dict[str, tuple[BugClass, SourceKind]],
    root: Path | None = None,
    texts: dict[str, bytes] | None = None,
    done: dict | None = None,
) -> Finding:
    rule_id = result["extra"]["metadata"]["rowan_rule"]
    cls, kind = rules[rule_id]
    return Finding(
        rule=rule_id,
        cwe=cls.cwe,
        base_severity=cls.base_severity,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=kind,
        flow=parse_trace(result["extra"]["dataflow_trace"], root, texts, done).steps,
        message=" ".join(cls.message.split()),
    )


# ---------------------------------------------------------------------------
# Saved runs
#
# A rescan of an unchanged repo runs the same batches again. A batch's answer depends
# only on the rules as run (opaque-call sanitizers included), the files in it (path and
# bytes) and the code running: this module, rowan2.rules, and the Opengrep binary. All
# of them make the key. A file Opengrep skips unread (over MAX_TARGET_BYTES) is keyed as
# skipped, since its bytes cannot change the answer. What is saved is the part of the
# run's JSON that scan() reads (_reduce), so a cached batch replays its findings,
# failed files and bounds exactly; a run that timed out is never saved. The answers a
# scan used are saved after it, as plain JSON outside the repo. An answer that does not
# check out (_parse) is a miss.
# ---------------------------------------------------------------------------

RUNS_FORMAT = 1


def _source_hash(*paths: Path) -> str:
    """sha256 of the given source files, joined as the old _CODE layout did.

    The cache key must change when the code changes, which is why it hashes
    source rather than a version string alone. But a bundled install (zipapp,
    some bundlers) may have no source on disk, and import must not raise
    there: fall back to the version, which is the only key a bundled build
    changes with. Deliberate, not an accident: see issue #39.
    """
    try:
        return hashlib.sha256(b"\0".join(p.read_bytes() for p in paths)).hexdigest()
    except OSError:
        return hashlib.sha256(__version__.encode()).hexdigest()


_CODE = _source_hash(Path(__file__), Path(__file__).parent / "rules.py")


def _cache_dir() -> Path:
    env = os.environ.get("ROWAN2_CACHE_DIR")
    if env:
        return Path(env).expanduser()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "rowan2"
    xdg = os.environ.get("XDG_CACHE_HOME")
    return (Path(xdg) if xdg else Path.home() / ".cache") / "rowan2"


def _write_cache(store: Path, text: str) -> None:
    """Write `text` to `store` atomically, or skip the write.

    The temp file is made by mkstemp in the same directory (so the final
    os.replace stays on one filesystem): its name is unpredictable and it
    is created exclusively at mode 0600, so a planted symlink or file can
    neither be written through nor block the write. That is deliberate:
    a predictable `<store>.<pid>.tmp` name lets anyone with write access
    to the cache directory turn every save into a skipped save by planting
    that one name. A temp file killed mid-write is orphaned here (its name
    is never reused), which is one small file per killed scan, not a
    correctness problem: caches are validated on load and a miss only
    costs a cold scan. The cache directory is created 0700 when missing,
    and a pre-existing group- or world-writable directory is refused
    (POSIX only: Windows reports no such mode bits). A failed write is
    skipped, never raised, as the callers' finally paths require.
    """
    parent = store.parent
    try:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt" and stat.S_IMODE(parent.stat().st_mode) & 0o022:
            return
    except OSError:
        return
    try:
        fd, tmp_name = tempfile.mkstemp(dir=parent, prefix=f"{store.name}.", suffix=".tmp")
    except OSError:
        return
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, store)
    except OSError:
        tmp.unlink(missing_ok=True)


class _Runs:
    def __init__(self, root: Path, store: Path):
        self.root, self.store = root, store
        self.old: dict[str, Any] = {}
        self.used: dict[str, Any] = {}
        try:
            data = json.loads(store.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(data, dict) and data.get("format") == RUNS_FORMAT:
            answers = data.get("answers")
            if isinstance(answers, dict):
                self.old = answers

    @classmethod
    def open(cls, root: Path) -> "_Runs | None":
        """The saved runs for a scan of root, or None when the cache directory would
        be inside root or cannot be found."""
        try:
            cache = _cache_dir().resolve()
        except (OSError, RuntimeError):  # RuntimeError: no home directory
            return None
        if cache.is_relative_to(root):
            return None
        name = hashlib.sha256(str(root).encode()).hexdigest()[:32]
        return cls(root, cache / f"opengrep-infile-{name}.json")

    def key(self, binary: str, rules: str, batch: list[str]) -> str | None:
        try:
            st = os.stat(binary)
        except OSError:
            return None
        h = hashlib.sha256(f"{RUNS_FORMAT}\0{_CODE}\0{binary}\0{st.st_size}\0".encode())
        h.update(f"{st.st_mtime_ns}\0{len(rules)}\0".encode() + rules.encode())
        for rel in batch:
            data = read_source(self.root / rel, self.root)
            digest = "-" if data is None else hashlib.sha256(data).hexdigest()
            h.update(f"\0{rel}\0{digest}".encode())
        return h.hexdigest()

    def get(self, key: str, rules: dict) -> tuple | None:
        part = self.old.get(key)
        if part is None:
            return None
        try:
            parsed = _parse(part, rules, self.root)
        except (KeyError, IndexError, TypeError, ValueError, AttributeError, RecursionError):
            return None
        self.used[key] = part
        return parsed

    def put(self, key: str, part: dict) -> None:
        self.used[key] = part

    def save(self) -> None:
        """Write the answers this scan used, atomically; a failed write is skipped."""
        data = json.dumps(
            {"format": RUNS_FORMAT, "answers": self.used},
            separators=(",", ":"),
            sort_keys=True,
        )
        _write_cache(self.store, data)


def _reduce(out: dict) -> dict:
    """The part of one run's JSON that scan() reads, as saved."""
    results = []
    for r in out.get("results", []):
        extra = {}
        if r["extra"].get("dataflow_trace"):
            extra = {
                "metadata": {"rowan_rule": r["extra"]["metadata"]["rowan_rule"]},
                "dataflow_trace": r["extra"]["dataflow_trace"],
            }
        elif r["extra"].get("metadata", {}).get("rowan_check"):
            extra = {
                "metadata": {"rowan_rule": r["extra"]["metadata"]["rowan_rule"]},
                "lines": r["extra"].get("lines", ""),
            }
            results.append({"path": r["path"], "start": r["start"], "extra": extra})
            continue
        results.append({"path": r["path"], "extra": extra})
    paths = out.get("paths", {})
    return {
        "results": results,
        "errors": [{"path": e["path"], "type": e.get("type")} for e in out.get("errors", [])],
        "scanned": list(paths.get("scanned", [])),
        "skipped": [
            {"path": s["path"], "reason": s.get("reason")} for s in paths.get("skipped", [])
        ],
    }


def _slice_part(part: dict, rel: str) -> dict:
    """The slice of a _reduce()d run belonging to one repo-relative file `rel`."""
    return {
        "results": [r for r in part["results"] if r["path"] == rel],
        "errors": [e for e in part["errors"] if e["path"] == rel],
        "scanned": [p for p in part["scanned"] if p == rel],
        "skipped": [s for s in part["skipped"] if s["path"] == rel],
    }


def _parse(part: dict, rules: dict, root: Path | None = None) -> tuple:
    """(findings, paths of results without a trace, errors and skips as (path, a bound
    was hit), paths scanned) of a _reduce()d run. Raises on any other shape."""
    findings, untraced, errors, skipped = [], [], [], []
    texts: dict[str, bytes] = {}
    done: dict = {}
    for r in part["results"]:
        if not isinstance(r["path"], str):
            raise TypeError("path")
        if r["extra"].get("dataflow_trace"):
            findings.append(_finding(r, rules, root, texts, done))
        elif "lines" in r["extra"]:
            check = rules[r["extra"]["metadata"]["rowan_rule"]][0]
            if not isinstance(check, Check):
                raise TypeError("lines")
            findings.append(_check_finding(r, check))
        else:
            untraced.append(r["path"])
    for err in part["errors"]:
        kind = err["type"]
        kind = kind[0] if isinstance(kind, list) else kind
        if not isinstance(err["path"], str) or not isinstance(kind, (str, type(None))):
            raise TypeError("error")
        errors.append((err["path"], kind in BOUND_ERRORS))
    for skip in part["skipped"]:
        if not isinstance(skip["path"], str) or not isinstance(skip["reason"], (str, type(None))):
            raise TypeError("skip")
        skipped.append((skip["path"], skip["reason"] in BOUND_SKIPS))
    scanned = part["scanned"]
    if not all(isinstance(p, str) for p in scanned):
        raise TypeError("scanned")
    return findings, untraced, errors, skipped, scanned


_TAINT_ONLY_KEYS = ("by-side-effect", "exact")
_PY_SOURCE_HINTS: dict[SourceKind, tuple[frozenset[str], re.Pattern[bytes]]] = {
    SourceKind.credential: (
        frozenset({"py-credential-value"}),
        re.compile(
            rb"(?i)(?:password|passwd|secret|api_?key|private_?key|(?:access|refresh|auth|id|bearer)_?token)"
        ),
    ),
    SourceKind.weak_random: (
        frozenset({"py-weak-random", "py-unkeyed-hash-derivation"}),
        re.compile(
            rb"\b(?:random|uuid|hashlib|md5|sha1|sha224|sha256|sha384|sha512|blake2b|blake2s)\b"
        ),
    ),
    SourceKind.exception: (
        frozenset({"py-broad-exception"}),
        re.compile(rb"\b(?:Exception|BaseException|traceback|exc_info)\b"),
    ),
    SourceKind.file: (
        frozenset({"py-hf-hub-download"}),
        re.compile(rb"\b(?:hf_hub_download|snapshot_download)\b"),
    ),
    SourceKind.tool_param: (
        frozenset(
            {
                "py-langchain-tool-decorator",
                "py-function-tool-decorator",
                "py-tool-schema-dispatch",
                "py-langchain-basetool-run",
                "py-mcp-server-tool",
                "py-pydantic-ai-tool",
            }
        ),
        re.compile(
            rb"(?:langchain|crewai|function_tool|fastmcp|\bmcp\b|pydantic_ai|input_schema|['\"]parameters['\"])"
        ),
    ),
    SourceKind.llm_output: (
        frozenset(
            {
                "py-openai-chat-completion",
                "py-anthropic-messages",
                "py-langchain-invoke",
                "py-openai-agents-runner",
                "py-pydantic-ai-run",
                "py-google-adk-runner",
                "py-claude-agent-sdk",
                "py-openai-responses",
                "py-anthropic-messages-stream",
                "py-litellm-completion",
                "py-ollama-chat",
                "py-llm-http-endpoint",
                "py-google-genai",
                "py-bedrock-runtime",
                "py-cohere-chat",
            }
        ),
        re.compile(
            rb"(?:\b(?:completions|max_tokens|invoke|ainvoke|Runner|pydantic_ai|adk|claude_agent_sdk|openai|anthropic|litellm|ollama|genai|cohere)\b|bedrock-runtime|/api/(?:chat|generate)|/chat/completions|/(?:v1|beta)/completions|/v1/responses|/v1/messages)"
        ),
    ),
    SourceKind.http_input: (
        frozenset(
            {
                "py-flask-request",
                "py-fastapi-route-param",
                "py-starlette-request",
                "py-django-request",
                "py-flask-request-body",
                "py-quart-request",
                "py-django-request-files",
                "py-fastapi-upload-file",
                "py-http-server-handler",
                "py-fastapi-body-model",
                "py-flask-request-param",
                "py-gradio-handler",
                "py-streamlit-widget",
                "py-chainlit-on-message",
                "py-drf-request",
                "py-django-request-body",
                "py-python-multipart-on-file",
                "py-aiohttp-web-request",
                "py-tornado-request-handler",
                "py-sanic-request",
                "py-bottle-request",
                "py-litestar-request",
                "py-falcon-request",
                "py-mcp-token-verifier",
            }
        ),
        re.compile(
            rb"(?:\b(?:flask|werkzeug|quart|django|rest_framework|gradio|streamlit|chainlit|UploadFile|Request|BaseHTTPServer|SimpleHTTPServer|multipart|python_multipart|create_form_parser|parse_form|FormParser|aiohttp|tornado|sanic|bottle|litestar|falcon|TokenVerifier)\b|\.(?:GET|POST|FILES)\b|(?:import|from)\s+http\b|@[^\n]*\.(?:get|post|put|patch|delete|api_route)\b)"
        ),
    ),
}


def _python_source_kind_rules(ruleset: RuleSet, kinds: set[SourceKind]) -> list[dict]:
    """Search rules that mark which Python files hold at least one source of a kind."""
    out = []
    for kind in sorted(kinds, key=lambda k: k.value):
        patterns = [
            {k: v for k, v in s.opengrep.items() if k not in _TAINT_ONLY_KEYS}
            for s in sorted(ruleset.sources, key=lambda s: s.id)
            if s.language == "python" and s.kind == kind
        ]
        if not patterns:
            continue
        out.append(
            {
                "id": f"__src__.{kind.value}",
                "languages": list(OPENGREP_LANGUAGES["python"]),
                "severity": "INFO",
                "message": kind.value,
                "metadata": {"rowan_source_kind": kind.value},
                "pattern-either": patterns,
            }
        )
    return out


def scan(
    target: Path,
    ruleset: RuleSet,
    timeout: int = 600,
    sanitizers: dict[str, list[dict]] | None = None,
    cache: bool = False,
    jobs: int = 6,
    py_source_files: dict[SourceKind, set[str]] | None = None,
) -> ScanResult:
    """Scan a file or directory. Paths in the result are relative to the
    directory (or to the file's parent) and use POSIX separators. `sanitizers` maps a
    class language to patterns added to that language's rules (rowan2.crossfile uses
    them to stop calls into repo code passing taint through); the rules version is that
    of the specs alone. `cache` reuses and saves batch answers (_Runs). `jobs` is the
    cores Opengrep may use (--jobs). `py_source_files`, when provided, supplies the
    Python files containing each SourceKind so Stage 1 skips source discovery."""
    binary = require_opengrep()
    unknown = sorted(
        {c.language for c in [*ruleset.classes, *ruleset.checks]} - OPENGREP_LANGUAGES.keys()
    )
    if unknown:
        raise OpengrepError(f"no file discovery for languages {unknown}")
    specs = [*ruleset.classes, *ruleset.checks]
    languages = {lang for spec in specs for lang in OPENGREP_LANGUAGES[spec.language]}

    root, files = discover(Path(target).resolve(), languages)
    # Excluded files are left out of the runs; they end up listed as not analyzed.
    left_out = excluded(root, files)
    # A check's entry has no source kind: its results are pattern-only (_check_finding).
    rules = {**ruleset.rules(), **{c.id: (c, None) for c in ruleset.checks}}
    rules_yaml = generate(ruleset)
    # The store specs change what the cross-file layer reports, so they version it too.
    stores = [s.model_dump() for s in ruleset.stores]
    versioned = rules_yaml + (yaml.safe_dump(stores, sort_keys=True) if stores else "")
    doc = yaml.safe_load(rules_yaml)
    run_yaml = rules_yaml
    if sanitizers and any(sanitizers.values()):
        for rule in doc["rules"]:
            if rule.get("mode") != "taint":
                continue  # a setting check: no taint to sanitize
            extra = sanitizers.get(rules[rule["id"]][0].language, [])
            rule["pattern-sanitizers"] = [*rule.get("pattern-sanitizers", []), *extra]
        run_yaml = yaml.dump(doc, Dumper=_NoAliasDumper, sort_keys=True, width=1000)
    # One Opengrep run per batch of files, all within the one timeout.
    findings: list[Finding] = []
    untraced: list[str] = []
    errors: list[tuple[str, bool]] = []
    skipped: list[tuple[str, bool]] = []
    scanned: set[str] = set()
    timed_out: set[str] = set()
    runs = _Runs.open(root) if cache else None
    deadline = time.monotonic() + timeout
    to_scan = [p for p in files if p not in left_out]
    misses: list[str] = []
    if runs:
        for rel in to_scan:
            fkey = runs.key(binary, run_yaml, [rel])
            parsed = runs.get(fkey, rules) if fkey else None
            if parsed is None:
                misses.append(rel)
            else:
                findings += parsed[0]
                untraced += parsed[1]
                errors += parsed[2]
                skipped += parsed[3]
                scanned.update(parsed[4])
    else:
        misses = to_scan
    py_misses = [p for p in misses if p.endswith(EXTENSIONS["python"])]
    other_misses = [p for p in misses if not p.endswith(EXTENSIONS["python"])]
    py_check_rules = [
        r for r in doc["rules"] if "python" in r.get("languages", []) and r.get("mode") != "taint"
    ]
    py_taint_by_kind: dict[SourceKind, list[dict]] = {}
    for r in doc["rules"]:
        if (
            "python" in r.get("languages", [])
            and r.get("mode") == "taint"
            and r.get("pattern-sources")
        ):
            kind = rules[r["id"]][1]
            py_taint_by_kind.setdefault(kind, []).append(r)
    if py_misses and not py_taint_by_kind:
        other_misses = misses
        py_misses = []
    with tempfile.TemporaryDirectory(prefix="rowan2_rules_") as tmp:
        tmp_dir = Path(tmp)
        if other_misses:
            rules_file = tmp_dir / "rules.yaml"
            rules_file.write_text(run_yaml, encoding="utf-8")
            for batch in _batches(other_misses, MAX_BATCH_FILES):
                left = deadline - time.monotonic()
                try:
                    out = _run(binary, rules_file, root, batch, left, jobs) if left > 0 else None
                except subprocess.TimeoutExpired:
                    out = None
                if out is None:
                    timed_out.update(batch)
                    continue
                part = _reduce(out)
                parsed = _parse(part, rules, root)
                # Saved per file, as looked up above, so one edited file reruns alone.
                if runs:
                    for rel in batch:
                        fkey = runs.key(binary, run_yaml, [rel])
                        if fkey:
                            runs.put(fkey, _slice_part(part, rel))
                findings += parsed[0]
                untraced += parsed[1]
                errors += parsed[2]
                skipped += parsed[3]
                scanned.update(parsed[4])
        if py_misses:
            files_by_kind: dict[SourceKind, set[str]] = (
                {k: set(v) for k, v in py_source_files.items()}
                if py_source_files is not None
                else {}
            )
            needed_kinds = set() if py_source_files is not None else set(py_taint_by_kind.keys())
            file_parts: dict[str, dict] = {}
            # Stage 1a: run only Python check rules on every miss for fast error/skip reporting.
            if py_check_rules:
                stage1_file = tmp_dir / "stage1.yaml"
                stage1_file.write_text(
                    yaml.dump(
                        {"rules": py_check_rules},
                        Dumper=_NoAliasDumper,
                        sort_keys=True,
                        allow_unicode=True,
                        width=1000,
                    ),
                    encoding="utf-8",
                )
                for batch in _batches(py_misses, MAX_BATCH_FILES):
                    left = deadline - time.monotonic()
                    try:
                        out = (
                            _run(binary, stage1_file, root, batch, left, jobs) if left > 0 else None
                        )
                    except subprocess.TimeoutExpired:
                        out = None
                    if out is None:
                        timed_out.update(batch)
                        continue
                    part = _reduce(out)
                    for rel in batch:
                        file_parts[rel] = _slice_part(part, rel)
            else:
                file_parts = {
                    rel: {"results": [], "errors": [], "scanned": [rel], "skipped": []}
                    for rel in py_misses
                }
            # Stage 1b: byte-prefilter each Python SourceKind once per file, then discover sources.
            if needed_kinds and file_parts:
                actual_ids_by_kind: dict[SourceKind, set[str]] = {}
                for s in ruleset.sources:
                    if s.language == "python":
                        actual_ids_by_kind.setdefault(s.kind, set()).add(s.id)
                active_hints: dict[SourceKind, re.Pattern[bytes]] = {}
                for kind in needed_kinds:
                    spec = _PY_SOURCE_HINTS.get(kind)
                    if spec is not None and actual_ids_by_kind.get(kind, set()) == spec[0]:
                        active_hints[kind] = spec[1]
                candidates_by_kind: dict[SourceKind, list[str]] = {k: [] for k in needed_kinds}
                for rel in sorted(file_parts):
                    data = read_source(root / rel, root) if active_hints else None
                    for kind in needed_kinds:
                        hint_re = active_hints.get(kind)
                        if hint_re is None or (data is not None and hint_re.search(data)):
                            candidates_by_kind[kind].append(rel)
                for kind in sorted(needed_kinds, key=lambda k: k.value):
                    cands = candidates_by_kind[kind]
                    if not cands:
                        continue
                    if len(py_taint_by_kind[kind]) == 1:
                        files_by_kind.setdefault(kind, set()).update(cands)
                        continue
                    kind_src_rules = _python_source_kind_rules(ruleset, {kind})
                    if not kind_src_rules:
                        continue
                    stage1b_file = tmp_dir / f"stage1b_{kind.value}.yaml"
                    stage1b_file.write_text(
                        yaml.dump(
                            {"rules": kind_src_rules},
                            Dumper=_NoAliasDumper,
                            sort_keys=True,
                            allow_unicode=True,
                            width=1000,
                        ),
                        encoding="utf-8",
                    )
                    for batch in _batches(cands, MAX_BATCH_FILES):
                        left = deadline - time.monotonic()
                        try:
                            out = (
                                _run(binary, stage1b_file, root, batch, left, jobs)
                                if left > 0
                                else None
                            )
                        except subprocess.TimeoutExpired:
                            out = None
                        if out is None:
                            timed_out.update(batch)
                            continue
                        for r in out.get("results", []):
                            sk = r.get("extra", {}).get("metadata", {}).get("rowan_source_kind")
                            if sk is not None:
                                files_by_kind.setdefault(SourceKind(sk), set()).add(r["path"])
            for kind in sorted(py_taint_by_kind, key=lambda k: k.value):
                kind_files = sorted(
                    f for f in files_by_kind.get(kind, ()) if f in file_parts and f not in timed_out
                )
                if not kind_files:
                    continue
                kind_file = tmp_dir / f"stage2_{kind.value}.yaml"
                kind_file.write_text(
                    yaml.dump(
                        {"rules": py_taint_by_kind[kind]},
                        Dumper=_NoAliasDumper,
                        sort_keys=True,
                        allow_unicode=True,
                        width=1000,
                    ),
                    encoding="utf-8",
                )
                for batch in _batches(kind_files, MAX_BATCH_FILES):
                    left = deadline - time.monotonic()
                    try:
                        out = _run(binary, kind_file, root, batch, left, jobs) if left > 0 else None
                    except subprocess.TimeoutExpired:
                        out = None
                    if out is None:
                        timed_out.update(batch)
                        continue
                    part = _reduce(out)
                    for rel in batch:
                        sub = _slice_part(part, rel)
                        dst = file_parts[rel]
                        dst["results"].extend(sub["results"])
                        dst["errors"].extend(sub["errors"])
                        dst["skipped"].extend(sub["skipped"])
                        for p in sub["scanned"]:
                            if p not in dst["scanned"]:
                                dst["scanned"].append(p)
            for rel, part in file_parts.items():
                parsed = _parse(part, rules, root)
                findings += parsed[0]
                untraced += parsed[1]
                errors += parsed[2]
                skipped += parsed[3]
                scanned.update(parsed[4])
                if runs and rel not in timed_out:
                    fkey = runs.key(binary, run_yaml, [rel])
                    if fkey:
                        runs.put(fkey, part)
    if runs:
        runs.save()

    # Every file handed to Opengrep is either parsed or listed as failed.
    failed: dict[str, bool] = {}  # path -> failed because a bound was hit
    for path, bound in errors:
        failed[path] = failed.get(path, False) or bound
    for path, bound in skipped:
        if path in files:
            failed[path] = failed.get(path, False) or bound
    for path in timed_out:
        failed[path] = True
    failed.update(left_out)
    for path in files:
        if path not in scanned:
            failed.setdefault(path, path in timed_out)
    # Opengrep's Python parser recovers from many syntax errors without reporting them,
    # so the file looks parsed while part of it was skipped. Check with Python's own
    # parser and count such files as not fully analyzed.
    for path in files:
        if not path.endswith(EXTENSIONS["python"]) or path in failed:
            continue
        data = read_source(root / path, root)
        if data is None:
            failed[path] = False
            continue
        try:
            tree = ast.parse(data, filename=path)
        except (SyntaxError, ValueError):
            failed[path] = False
            continue
        except (RecursionError, MemoryError):  # nested past the parser's limits
            failed[path] = True
            continue
        if _too_deep(tree):
            failed[path] = True
    # A result without a dataflow trace has no evidence to report. Its file counts as
    # not fully analyzed, as if a bound was hit there, rather than silently losing it.
    for path in untraced:
        failed[path] = True

    coverage = {}
    for lang in sorted(languages):
        mine = [p for p in files if p.endswith(EXTENSIONS[lang])]
        bad = sorted(p for p in mine if p in failed)
        coverage[lang] = LanguageCoverage(
            files_parsed=len(mine) - len(bad),
            files_failed=len(bad),
            calls_unresolved=0,
            bounds_hit=sum(failed[p] for p in bad),
            failed_files=bad,
        )

    return ScanResult(
        engine_version=f"rowan2 {__version__}; opengrep {_version(binary)}",
        rules_version="sha256:" + hashlib.sha256(versioned.encode("utf-8")).hexdigest()[:16],
        input_hash=hash_inputs((p, root / p) for p in files),
        coverage=coverage,
        findings=findings,
    )


def with_source_assumptions(
    root: Path, ruleset: RuleSet, findings: list[Finding], timeout: int
) -> list[Finding]:
    """Each flow that starts at a source whose spec `assumes` something (rules.Source)
    gets that as a "source-chooser" assumption at its source line, which lowers its
    severity one level. Opengrep's rules join the sources of a kind into one, so which
    spec matched is found again here, with the specs' own patterns, in the files the
    flows start in. A flow that already has the assumption is left as it is."""
    specs = [s for s in ruleset.sources if s.assumes]
    starts: dict[str, set[str]] = {}  # spec id -> files flows of its kind and language start in
    for f in findings:
        first = f.flow[0]
        for spec in specs:
            if (
                f.source_kind == spec.kind
                and first.kind == StepKind.source
                and first.file.endswith(EXTENSIONS[spec.language])
            ):
                starts.setdefault(spec.id, set()).add(first.file)
    binary = find_opengrep()
    if not starts or binary is None:
        return findings
    rules = [
        {
            "id": f"assume.{spec.id}",
            "languages": list(OPENGREP_LANGUAGES[spec.language]),
            "severity": "INFO",
            "message": spec.id,
            "metadata": {"rowan_source": spec.id},
            # A search rule takes no taint options (crossfile._kind_rules does the same).
            "pattern-either": [
                {k: v for k, v in spec.opengrep.items() if k not in ("by-side-effect", "exact")}
            ],
        }
        for spec in specs
        if spec.id in starts
    ]
    files = sorted(set().union(*starts.values()))
    matches: list[tuple[str, str, tuple[int, int], tuple[int, int]]] = []
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(prefix="rowan2_assume_") as tmp:
        rules_file = Path(tmp) / "rules.yaml"
        rules_file.write_text(
            yaml.dump({"rules": rules}, Dumper=_NoAliasDumper, sort_keys=True), encoding="utf-8"
        )
        for batch in _batches(files):
            left = deadline - time.monotonic()
            if left <= 0:
                return findings  # unknown which spec matched: nothing is assumed
            try:
                out = _run(binary, rules_file, root, batch, left, 1)
            except subprocess.TimeoutExpired:
                return findings
            for r in out.get("results", []):
                start, end = r["start"], r["end"]
                matches.append(
                    (
                        r["extra"]["metadata"]["rowan_source"],
                        r["path"],
                        (start["line"], start.get("col", 0)),
                        (end["line"], end.get("col", 0)),
                    )
                )
    by_id = {spec.id: spec for spec in specs}
    out_findings = []
    for f in findings:
        first = f.flow[0]
        at = (first.line, first.column if first.column is not None else 0)
        spec = next(
            (
                by_id[sid]
                for sid, path, start, end in matches
                if path == first.file
                and f.source_kind == by_id[sid].kind
                and (
                    start <= at <= end if first.column is not None else start[0] <= at[0] <= end[0]
                )
            ),
            None,
        )
        if spec is None or any(a.kind == "source-chooser" for a in f.assumptions):
            out_findings.append(f)
            continue
        detail = " ".join(spec.assumes.split())
        assumption = Assumption(
            kind="source-chooser", file=first.file, line=first.line, detail=detail
        )
        out_findings.append(
            Finding(**{**f.model_dump(), "assumptions": [*f.assumptions, assumption]})
        )
    return out_findings
