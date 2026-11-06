"""Summaries of installed libraries: which of a library's public functions reach a
given function through the library's own resolved calls (docs/v2/dep-summaries.md).

`definitions` and `entry_points` are also what scripts/build_vuln_symbols.py uses to
add the pack's callgraph entries, from a release instead of an installed library.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import warnings
from dataclasses import dataclass
from importlib.metadata import distributions
from pathlib import Path

from rowan2 import opengrep
from rowan2.resolve_py import PROBE, LangserverError, Resolver
from rowan2.versions import normalize_name

# Calls from a public function down to the vulnerable one (the pack builder's DEPTH).
DEPTH = 6
LEVELS = 3  # libraries between the repo and the vulnerable package
CACHE_FORMAT = 1
MAX_LIBRARIES = 16  # summaries per advisory
# Summaries per scan, cached or not, so a warm scan answers as a cold one does. About
# 14 s each when computed (ai-red, 2026-11-03), so a cold scan adds about 10 minutes.
MAX_SUMMARIES = 40


def _module_defs(body: list[ast.stmt]):
    """The function and class definitions a module body makes, also under if/try."""
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield node
        elif isinstance(node, (ast.If, ast.Try, ast.With)):
            inner = [*node.body, *getattr(node, "orelse", []), *getattr(node, "finalbody", [])]
            for handler in getattr(node, "handlers", []):
                inner += handler.body
            yield from _module_defs(inner)


def _exported(tree: ast.Module) -> set[str] | None:
    """The module's `__all__`, or None when it sets none or builds it at run time."""
    names: set[str] = set()
    seen = dynamic = False
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            targets, value = [node.target], node.value
        else:
            continue
        if not any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            continue
        seen = True
        if isinstance(value, (ast.List, ast.Tuple)) and all(
            isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts
        ):
            names.update(e.value for e in value.elts)
        else:
            dynamic = True
    return names if seen and not dynamic else None


def definitions(root: Path) -> tuple[dict[str, str], set[str]]:
    """(every function and method -> its root-relative file, the public ones).

    Public: in a module with no leading underscore in its dotted path, a top-level
    function or a method of a top-level class (or of a class nested in one), with no
    leading underscore in any name but `__init__` (the constructor), and when the module
    sets `__all__`, the function or class is listed in it."""
    every: dict[str, str] = {}
    public: set[str] = set()

    def walk(node: ast.AST, prefix: str, rel: str, shown: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}.{child.name}"
                ok = shown and (not child.name.startswith("_") or child.name == "__init__")
                if not isinstance(child, ast.ClassDef):
                    every.setdefault(name, rel)
                    if ok:
                        public.add(name)
                    ok = False  # a function's nested functions cannot be called from outside
                walk(child, name, rel, ok)
            else:
                walk(child, prefix, rel, False)

    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        parts = rel[: -len(".py")].split("/")
        if parts[-1] == "__init__":
            parts.pop()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(path.read_bytes())
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        module = ".".join(parts)
        exported = _exported(tree)
        module_ok = not any(p.startswith("_") for p in parts)
        for node in _module_defs(tree.body):
            shown = module_ok and (exported is None or node.name in exported)
            holder = ast.Module(body=[node], type_ignores=[])
            walk(holder, module, rel, shown)
    return every, public


def entry_points(
    resolver: Resolver,
    every: dict[str, str],
    public: set[str],
    targets: dict[str, bool],
    depth: int = DEPTH,
) -> dict[str, tuple[bool, tuple[str, ...]]]:
    """Public function -> (whether the path is good, the path from it down to one of
    `targets`), the shortest within `depth` calls. `targets` maps a vulnerable function to
    whether its symbol is high confidence; a path is good when that is so and every call
    on it is type-resolved. Of two paths of one length, a good one wins, then the one
    that sorts first. A good path also wins over a shorter one that is not, so a guessed
    edge (a name match, a subclass override) never hides a type-resolved path. Targets
    the release does not define are skipped."""
    frontier = {q: (high, (q,)) for q, high in sorted(targets.items()) if q in every}
    files = {q: every[q] for q in frontier}
    seen = dict(frontier)
    for _ in range(depth):
        if not frontier:
            break
        found: dict[str, tuple[bool, tuple[str, ...]]] = {}
        for e in resolver.calls_to({(files[q], q) for q in frontier}):
            if e.callee not in frontier:
                continue
            good, path = frontier[e.callee]
            new = (good and e.how == "type-resolved", (e.caller, *path))
            if e.caller in seen and (seen[e.caller][0] or not new[0]):
                continue
            old = found.get(e.caller)
            if old is None or (not new[0], new[1]) < (not old[0], old[1]):
                found[e.caller] = new
                files[e.caller] = e.file
        seen.update(found)
        frontier = found
    return {q: v for q, v in sorted(seen.items()) if q in public and len(v[1]) > 1}


@dataclass(frozen=True)
class Library:
    """One installed distribution."""

    name: str  # normalized distribution name
    version: str
    site: Path  # the site-packages directory it is installed in
    tops: tuple[str, ...]  # its top-level packages and modules there (`clientlib`, `six.py`)
    files: tuple[str, ...]  # its .py files, site-relative


def site_dirs(python: Path) -> list[Path]:
    """The interpreter's site-packages directories. It is run with the probe the
    resolver runs (rowan2.resolve_py.PROBE), which imports nothing of the project's."""
    try:
        # The project's interpreter, list-form argv, no shell, as the resolver runs it.
        proc = subprocess.run(  # noqa: S603
            [str(python), "-c", PROBE], capture_output=True, text=True, timeout=60
        )
        paths = json.loads(proc.stdout)[2]
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError, IndexError):
        return []
    out = []
    for p in paths:
        path = Path(p)
        if path.name in ("site-packages", "dist-packages") and path.is_dir():
            out.append(path.resolve())
    return out


def libraries(sites: list[Path]) -> dict[str, Library]:
    """The distributions installed in these directories, by normalized name, read from
    their RECORD files: nothing of them is imported or run."""
    out: dict[str, Library] = {}
    for site in sites:
        for dist in distributions(path=[str(site)]):
            name = dist.metadata["Name"]
            if not name or normalize_name(name) in out:
                continue
            files = sorted(
                str(f)
                for f in dist.files or []
                if str(f).endswith(".py") and not str(f).startswith("..")
            )
            tops = sorted(
                {f.split("/")[0] for f in files if "/" in f} | {f for f in files if "/" not in f}
            )
            out[normalize_name(name)] = Library(
                normalize_name(name), dist.version, site, tuple(tops), tuple(files)
            )
    return out


def importers(libs: dict[str, Library], target: Library) -> list[Library]:
    """The libraries, other than target, with a file that imports target's top-level
    modules (import_index). Erring towards more: one wrongly taken in is only
    summarized; one missed would let a call through it go unseen."""
    roots = {t.removesuffix(".py") for t in target.tops}
    index = import_index(libs)
    return [libs[name] for name in sorted(index) if name != target.name and index[name] & roots]


@dataclass
class Budget:
    """Summaries a scan may still take (MAX_SUMMARIES), and how many it refused."""

    left: int
    refused: int = 0

    @property
    def cut(self) -> bool:
        return self.refused > 0

    def take(self) -> bool:
        if self.left <= 0:
            self.refused += 1
            return False
        self.left -= 1
        return True


@dataclass(frozen=True)
class Summary:
    """A library's functions that reach the targets: qualname -> (good, path down to the
    target, which is the last name). Good is as for the pack's callgraph entries: every
    call on the path type-resolved and the target high confidence. Complete when every
    call written with a target's name, in the library's files that import the targets'
    package, was resolved."""

    entries: dict[str, tuple[bool, tuple[str, ...]]]
    complete: bool


def summarize(lib: Library, targets: dict[str, bool], python: Path, env: str = "") -> Summary:
    """The library's summary for `targets` (qualname -> high confidence), from its
    installed .py files copied to a private directory (so its modules have their real
    names) and resolved with the project's interpreter, so calls into other installed
    packages resolve as library calls. With `env` (_env_key), cached: a summary also
    depends on the code of what the library calls, so the key holds every installed
    distribution's version."""
    store = None
    if env:
        try:
            cache = opengrep._cache_dir()
        except (OSError, RuntimeError):  # RuntimeError: no home directory
            cache = None
        if cache is not None:
            key = json.dumps([env, lib.name, lib.version, sorted(targets.items())])
            store = cache / f"summary-{hashlib.sha256(key.encode()).hexdigest()[:32]}.json"
            got = _load_summary(store)
            if got is not None:
                return got
    summary = _summarize(lib, targets, python)
    if store is not None:
        entries = [[q, good, list(path)] for q, (good, path) in summary.entries.items()]
        opengrep._write_cache(store, json.dumps({"entries": entries, "complete": summary.complete}))
    return summary


def _load_summary(store: Path) -> Summary | None:
    try:
        data = json.loads(store.read_text(encoding="utf-8"))
        entries = {q: (bool(good), tuple(map(str, path))) for q, good, path in data["entries"]}
        return Summary(entries, bool(data["complete"]))
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _env_key(libs: dict[str, Library], python: Path) -> str:
    """What every summary in this environment depends on: the installed distributions
    and their versions, the interpreter, and this module's format."""
    listed = sorted((lib.name, lib.version) for lib in libs.values())
    return json.dumps([CACHE_FORMAT, str(python), listed])


def needs_resolver(lib: Library, targets: dict[str, bool]) -> bool:
    """Whether summarizing the library for these targets starts the resolver: some file
    of it imports the targets' package and writes a target's name. Read from its
    files only, so a scan's budget (Budget) does not depend on the cache."""
    return bool(_asked_files(lib, targets)[1])


def _asked_files(lib: Library, targets: dict[str, bool]) -> tuple[dict[str, bytes], set[str]]:
    """(the sources of the library's files that import the targets' package, those of
    them the resolver is asked about). The resolver is asked only about calls written
    with a target's name in a file that imports the targets' package: with no such
    file there is nothing to ask, and the summary is empty and complete without
    starting it. Only the files that import the package are read (_file_roots)."""
    roots = {t.split(".")[0] for t in targets}
    names = sorted({t.rsplit(".", 1)[-1] for t in targets})
    named = re.compile(r"\b(?:" + "|".join(re.escape(n) for n in names) + r")\b")
    sources, asked = {}, set()
    for rel, imported in _file_roots(lib).items():
        if not imported & roots:
            continue
        data = opengrep.read_source(lib.site / rel, lib.site)  # bounded, no symlinks
        if data is None:
            continue
        sources[rel] = data
        if named.search(data.decode("utf-8", errors="replace")):
            asked.add(rel)
    return sources, asked


def _summarize(lib: Library, targets: dict[str, bool], python: Path) -> Summary:
    from rowan2.deps import _matches  # deps imports this module

    _, importing = _asked_files(lib, targets)
    if not importing:
        return Summary({}, True)
    names = sorted({t.rsplit(".", 1)[-1] for t in targets})
    sources = {}
    for rel in lib.files:  # the whole library: the walk back goes through any of it
        data = opengrep.read_source(lib.site / rel, lib.site)  # bounded, no symlinks
        if data is not None:
            sources[rel] = data
    root = Path(tempfile.mkdtemp(prefix="rowan-summary-"))
    resolver = None
    try:
        for rel, data in sources.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(data)
        every, _ = definitions(root)
        resolver = Resolver(root, python, cache=False)
        complete, hits = True, {}  # caller -> (good, target)
        for e in resolver.calls_named(names, lambda rel, _name: rel in importing):
            if e.callee is None:
                complete = False  # it may be the target
                continue
            for target, high in sorted(targets.items()):
                if _matches(e.callee, target, "", True):
                    good = high and e.how == "type-resolved"
                    old = hits.get(e.caller)
                    if old is None or (good and not old[0]):
                        hits[e.caller] = (good, target)
        up = entry_points(resolver, every, set(every), {c: g for c, (g, _) in hits.items()})
        entries = {c: (g, (c, t)) for c, (g, t) in hits.items()}
        for q, (good, path) in up.items():
            g, target = hits[path[-1]]
            entries.setdefault(q, (good and g, (*path, target)))
        return Summary(dict(sorted(entries.items())), complete)
    except (LangserverError, OSError):
        return Summary({}, False)
    finally:
        if resolver is not None:
            resolver.close()
        shutil.rmtree(root, ignore_errors=True)


def reach(
    libs: dict[str, Library],
    package: str,
    targets: dict[str, bool],
    python: Path,
    index: dict[str, set[str]] | None = None,
    budget: Budget | None = None,
) -> tuple[dict[str, tuple[bool, tuple[str, ...]]], bool]:
    """(functions, complete): the functions of installed libraries that reach one of
    `targets` (functions of `package`, qualname -> high confidence), each with
    (good, path down to the target), through up to LEVELS libraries (an importer of
    the package, an importer of that, ...), and whether that is all of them: every
    library summarized completely, within LEVELS and MAX_LIBRARIES. Not complete when
    the package is not installed. `index` is import_index(libs), when the caller
    asks about several packages of one environment. Each summary takes one from
    `budget`; with none left the walk stops there, not complete."""
    base = libs.get(normalize_name(package))
    if base is None:
        return {}, False
    index = import_index(libs) if index is None else index
    env = _env_key(libs, python)
    paths = {q: (good, (q,)) for q, good in targets.items()}
    found: dict[str, tuple[bool, tuple[str, ...]]] = {}
    frontier = {base.name: dict(targets)}
    complete, count = True, 0
    for _ in range(LEVELS):
        users: dict[str, dict[str, bool]] = {}
        for name, wanted in frontier.items():
            roots = {t.removesuffix(".py") for t in libs[name].tops}
            for user, imported in index.items():
                if user != base.name and user != name and imported & roots:
                    users.setdefault(user, {}).update(wanted)
        frontier = {}
        for user, wanted in sorted(users.items()):
            if not needs_resolver(libs[user], wanted):
                continue  # empty and complete, at no cost: no budget taken
            if count >= MAX_LIBRARIES or (budget is not None and not budget.take()):
                return found, False
            count += 1
            summary = summarize(libs[user], wanted, python, env)
            complete = complete and summary.complete
            new = {}
            for q, (good, path) in summary.entries.items():
                if q in paths:
                    continue
                t_good, t_path = paths[path[-1]]
                paths[q] = found[q] = (good and t_good, (*path[:-1], *t_path))
                new[q] = good and t_good
            if new:
                frontier[user] = new
        if not frontier:
            return found, complete
    return found, False  # some library past LEVELS may call these


_IMPORT_LINE = re.compile(
    r"^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import\b|import[ \t]+([\w. \t,]+))"
    r"|(?:import_module|__import__)\([ \t]*['\"]([\w.]+)",
    re.M,
)


def cost(
    libs: dict[str, Library], package: str, targets: dict[str, bool], index: dict[str, set[str]]
) -> int:
    """How many of the package's direct importers its walk would start the resolver
    for: the summaries the first level takes from a Budget."""
    base = libs.get(normalize_name(package))
    if base is None:
        return 0
    roots = {t.removesuffix(".py") for t in base.tops}
    return sum(
        1
        for name, imported in index.items()
        if name != base.name and imported & roots and needs_resolver(libs[name], targets)
    )


def import_index(libs: dict[str, Library]) -> dict[str, set[str]]:
    """Each library's imported top-level modules (_file_roots, all its files)."""
    return {name: set().union(*_file_roots(lib).values()) for name, lib in libs.items()}


_ROOTS: dict[tuple[str, str, str], dict[str, frozenset[str]]] = {}


def _file_roots(lib: Library) -> dict[str, frozenset[str]]:
    """Each .py file of the library -> the top-level modules it imports (any scope,
    also `import a, b` and import_module by name; relative imports are its own).
    Read once per library and version in a process: every walk asks again."""
    key = (str(lib.site), lib.name, lib.version)
    if key not in _ROOTS:
        out = {}
        for rel in lib.files:
            data = opengrep.read_source(lib.site / rel, lib.site)
            if data is None:
                continue
            roots: set[str] = set()
            for m in _IMPORT_LINE.finditer(data.decode("utf-8", errors="replace")):
                for part in (m.group(1), m.group(3)):
                    if part:
                        roots.add(part.split(".")[0])
                if m.group(2):
                    for item in m.group(2).split("#")[0].split(","):
                        word = item.split()[0] if item.split() else ""
                        roots.add(word.split(".")[0])
            out[rel] = frozenset(roots - {""})
        _ROOTS[key] = out
    return _ROOTS[key]
