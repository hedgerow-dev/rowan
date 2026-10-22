"""TypeScript and JavaScript call resolution: the TypeScript compiler, run on the Node
that basedpyright already brings, driven by a small extractor (ts/extract.js).

resolve_calls() hands the extractor every .ts, .tsx, .js (and friends) file the in-file
scan sees and gets back one CallEdge per call inside a function, plus the per-file
offset tables rowan2.crossfile stitches flows with (functions, parameters, calls,
returns). The compiler resolves imports, re-exports, class members and typed
receivers. A call it has no answer for (a receiver typed `any`, an import into a
package that is not installed) is matched by name to a repo function or method when
exactly one has that name, and marked how="name-match": a guess, never reported as
type-resolved.

The compiler (typescript 5.9.3, Apache-2.0) ships inside the wheel under ts/vendor, so
a scan needs no network and no Node or npm install of the user's own. Results are
cached outside the repo, keyed on every source and config file's content: a rescan of
an unchanged repo starts no Node.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from dataclasses import astuple
from pathlib import Path

from rowan2 import opengrep
from rowan2.resolve_py import HOWS, CallEdge, _cache_dir, _order, _save, _sha256

TS_DIR = Path(__file__).resolve().parent / "ts"
EXTRACTOR = TS_DIR / "extract.js"
TYPESCRIPT = TS_DIR / "vendor" / "typescript.js"
LANGUAGES = {"typescript", "javascript"}
CONFIG_FILES = ("tsconfig.json", "jsconfig.json", "package.json")
TIMEOUT = 900  # seconds for one extractor run; a repo past this is reported, not waited on
CACHE_FORMAT = 1


class ResolverError(RuntimeError):
    pass


def find_node() -> Path:
    """The Node runtime: ROWAN2_NODE, else the one basedpyright's wheel brings."""
    env = os.environ.get("ROWAN2_NODE")
    if env:
        path = Path(env).expanduser().resolve()
        if path.is_file() and os.access(path, os.X_OK):
            return path
        raise ResolverError(f"ROWAN2_NODE={env} is not an executable file")
    try:
        import nodejs_wheel  # the basedpyright dependency that carries Node
    except ImportError:
        nodejs_wheel = None
    if nodejs_wheel is not None:
        base = Path(nodejs_wheel.__file__).parent
        node = base / ("node.exe" if os.name == "nt" else "bin/node")
        if node.is_file():
            return node
    found = shutil.which("node")
    if found:
        return Path(found)
    raise ResolverError("node not found: install the basedpyright package or set ROWAN2_NODE")


def find_typescript() -> Path:
    env = os.environ.get("ROWAN2_TYPESCRIPT")
    if env:
        path = Path(env).expanduser().resolve()
        if path.is_file():
            return path
        raise ResolverError(f"ROWAN2_TYPESCRIPT={env} is not a file")
    if TYPESCRIPT.is_file():
        return TYPESCRIPT
    raise ResolverError(f"{TYPESCRIPT} is missing from the installed package")


def version() -> str:
    """The compiler's version, from its package data; "unknown" without it."""
    try:
        return (TYPESCRIPT.parent / "NOTICE.txt").read_text(encoding="utf-8").split()[1]
    except (OSError, IndexError):
        return "unknown"


def resolve_calls(root: Path, cache: bool = True) -> tuple[list[CallEdge], dict[str, dict]]:
    """(edges, tables) for the TypeScript and JavaScript files under root.

    `tables` maps each repo-relative file to its offset tables, in the shape
    rowan2.crossfile._index_ts reads. Every failure is raised as ResolverError.
    """
    root = Path(root).resolve()
    files = opengrep.discover(root, LANGUAGES)[1]
    if not files:
        return [], {}
    try:
        return _cached(root, files) if cache else _extract(root, files)
    except (OSError, ValueError, LookupError, TypeError) as exc:
        raise ResolverError(f"call resolution failed: {type(exc).__name__}: {exc}") from exc


def guard_facts(root: Path, files: list[str]) -> dict[str, dict | None]:
    """The extractor's guard mode: for each file, the form of its functions that
    rowan2.guards checks for early-exit guards, or None for a file that does not
    parse. Only parses, so it is quick and needs no call resolution. Every failure
    is raised as ResolverError."""
    if not files:
        return {}
    try:
        out = json.loads(
            _run({"root": str(Path(root).resolve()), "files": files, "mode": "guards"})
        )
    except (OSError, ValueError, RecursionError) as exc:
        raise ResolverError(f"guard facts failed: {exc}") from exc
    if not isinstance(out, dict):
        raise ResolverError("guard facts failed: not an object")
    return out


def _run(request: dict) -> bytes:
    """The extractor's output for one request."""
    node, typescript = find_node(), find_typescript()
    data = json.dumps({**request, "typescript": str(typescript)})
    try:
        # The bundled runtime and Rowan's own extractor, list-form argv, no shell.
        proc = subprocess.run(  # noqa: S603
            [str(node), str(EXTRACTOR)],
            input=data.encode("utf-8"),
            capture_output=True,
            timeout=TIMEOUT,
            cwd=TS_DIR,
        )
    except subprocess.TimeoutExpired as exc:
        raise ResolverError(f"the TypeScript extractor gave no answer in {TIMEOUT}s") from exc
    if proc.returncode:
        tail = proc.stderr.decode("utf-8", errors="replace").strip().splitlines()[-1:]
        raise ResolverError(f"the TypeScript extractor exited {proc.returncode}: {' '.join(tail)}")
    return proc.stdout


def _extract(root: Path, files: list[str]) -> tuple[list[CallEdge], dict[str, dict]]:
    out = json.loads(_run({"root": str(root), "files": files}))
    edges = _edges(out["edges"], set(files))
    tables = {t["file"]: t for t in out["files"]}
    if not _well_formed(tables, set(files)):
        raise ValueError("malformed tables")
    return edges, tables


def _edges(rows: list, files: set[str]) -> list[CallEdge]:
    """CallEdges from the extractor's rows, checked for shape."""
    out = []
    for row in rows:
        if not (isinstance(row, list) and len(row) == 8):
            raise ValueError("malformed edge")
        caller, file, line, col, callee, callee_file, callee_line, how = row
        if not (
            isinstance(caller, str)
            and file in files
            and type(line) is int
            and type(col) is int
            and (callee is None or isinstance(callee, str))
            and (callee_file is None or callee_file in files)
            and (callee_line is None or type(callee_line) is int)
            and how in HOWS
        ):
            raise ValueError("malformed edge")
        out.append(CallEdge(*row))
    return sorted(out, key=_order)


_SHAPES = {  # table -> the type of each field in one row
    "funcs": (str, str, int, (str, type(None)), list),
    "params": (int, str, str),
    "calls": (int, int, int, int, (str, type(None)), (str, type(None)), list, bool),
    "returns": (int, int, str),
    "spans": (int, int, str),
}


def _well_formed(tables: dict, files: set[str]) -> bool:
    """Whether every table has the rows rowan2.crossfile._index_ts reads."""
    for rel, table in tables.items():
        if rel not in files or not isinstance(table, dict):
            return False
        for name, shape in _SHAPES.items():
            rows = table.get(name)
            if not isinstance(rows, list):
                return False
            for row in rows:
                if not (isinstance(row, list) and len(row) == len(shape)):
                    return False
                if not all(
                    type(v) in (t if isinstance(t, tuple) else (t,))
                    for v, t in zip(row, shape, strict=True)
                ):
                    return False
                if name == "calls" and not all(
                    a is None
                    or (isinstance(a, list) and len(a) == 2 and all(type(x) is int for x in a))
                    for a in row[6]
                ):
                    return False
                if name == "funcs" and not all(isinstance(x, str) for x in row[4]):
                    return False
    return True


# ---------------------------------------------------------------------------
# Cache: the whole repo's edges and tables, reused only when nothing they depend on
# changed. Inside the repo that is every source file and every tsconfig, jsconfig and
# package.json; outside it, the extractor, the compiler, Node, and this module.
# Type declarations under node_modules change what resolves too, so they are
# fingerprinted by size and mtime. Any difference is a full miss.
# ---------------------------------------------------------------------------

RESOLVER = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _cached(root: Path, files: list[str]) -> tuple[list[CallEdge], dict[str, dict]]:
    store = _store(root)
    if store is None:
        return _extract(root, files)
    env = _env(root, files)
    old = _load(store, env, set(files))
    if old is not None:
        return old
    edges, tables = _extract(root, files)
    rows = [list(astuple(e)) for e in edges]
    _save(store, {"env": env, "edges": rows, "tables": tables})
    return edges, tables


def _store(root: Path) -> Path | None:
    try:
        cache = _cache_dir().resolve()
    except (OSError, RuntimeError):
        return None
    if cache.is_relative_to(root):
        return None
    return cache / f"calls-ts-{hashlib.sha256(str(root).encode()).hexdigest()[:32]}.json"


def _env(root: Path, files: list[str]) -> dict:
    node, typescript = find_node(), find_typescript()
    tree = {rel: _sha256(root / rel) for rel in files}
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d != "node_modules")
        for name in filenames:
            if name in CONFIG_FILES:
                tree[(here / name).relative_to(root).as_posix()] = _sha256(here / name)
    h = hashlib.sha256()
    modules = root / "node_modules"
    if modules.is_dir():
        for dirpath, dirnames, filenames in os.walk(modules):
            dirnames.sort()
            for name in sorted(filenames):
                if name.endswith((".ts", ".js", ".cts", ".mts", ".json")):
                    path = os.path.join(dirpath, name)
                    try:
                        st = os.stat(path)
                    except OSError:
                        continue
                    h.update(f"{path}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
    return {
        "format": CACHE_FORMAT,
        "resolver": RESOLVER,
        "extractor": _sha256(EXTRACTOR),
        "typescript": [str(typescript), _sha256(typescript)],
        "node": [str(node), _node_version(node)],
        "tree": dict(sorted(tree.items())),
        "node_modules": h.hexdigest(),
    }


def _node_version(node: Path) -> str:
    try:
        proc = subprocess.run(  # noqa: S603 (the runtime itself, no shell)
            [str(node), "--version"], capture_output=True, text=True, timeout=60
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return proc.stdout.strip() or "unknown"


def _load(store: Path, env: dict, files: set[str]) -> tuple[list[CallEdge], dict[str, dict]] | None:
    try:
        data = json.loads(store.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("env") != env:
        return None
    rows, tables = data.get("edges"), data.get("tables")
    if not (isinstance(rows, list) and isinstance(tables, dict)):
        return None
    if not _well_formed(tables, files):
        return None
    try:
        return _edges(rows, files), tables
    except ValueError:
        return None


if __name__ == "__main__":  # rowan2.resolve_ts <root>: the edges, one per line
    for edge in resolve_calls(Path(sys.argv[1]))[0]:
        print(*astuple(edge))
