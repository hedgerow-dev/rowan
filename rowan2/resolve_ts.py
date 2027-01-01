"""TypeScript and JavaScript call resolution: the TypeScript compiler, run on the Node
that basedpyright already brings, driven by a small extractor (ts/extract.js).

resolve_calls() hands the extractor every .ts, .tsx, .js (and friends) file the in-file
scan analyzes (rowan2.opengrep.sources) and gets back one CallEdge per call inside a
function, plus the per-file offset tables rowan2.crossfile stitches flows with
(functions, parameters, calls, returns). The compiler resolves imports, re-exports,
class members and typed receivers. A call it has no answer for (a receiver typed
`any`, an import into a package that is not installed) is matched by name to a repo
function or method when exactly one has that name, and marked how="name-match": a
guess, never reported as type-resolved. A method call on a repo class or interface also
gets how="override" edges to the methods of the repo classes below it, as in
rowan2.resolve_py (see Subclass overrides in ts/extract.js), every one of them: the walk
bounds a call with many (rowan2.crossfile.MAX_TARGETS).

The compiler (typescript 5.9.3, Apache-2.0) ships inside the wheel under ts/vendor, so
a scan needs no network and no Node or npm install of the user's own. Results are
cached outside the repo, keyed on every source file's content and on every other path
the compiler read or probed: a rescan of an unchanged repo starts no Node.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import stat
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
TIMEOUT = 900  # seconds for one extractor run; a repo past this is reported, not waited on
CACHE_FORMAT = 3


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
    _DEPS.pop(root, None)
    files = opengrep.sources(root, LANGUAGES)
    if not files:
        return [], {}
    try:
        edges, tables, deps = _cached(root, files) if cache else _extract(root, files)
    except (OSError, ValueError, LookupError, TypeError) as exc:
        raise ResolverError(f"call resolution failed: {type(exc).__name__}: {exc}") from exc
    _DEPS[root] = deps
    return edges, tables


def dependencies(root: Path) -> dict[str, str]:
    """Everything outside its source files that the last resolve_calls(root) in this
    process depended on, each with its state now (see _deps). Equal maps mean the
    compiler would read the same configs, package.json files and declarations. Empty
    when it has not run, or failed."""
    return _current(_DEPS.get(Path(root).resolve(), {}))


def _mode_facts(root: Path, files: list[str], mode: str, label: str) -> dict[str, dict | None]:
    if not files:
        return {}
    try:
        out = json.loads(_run({"root": str(Path(root).resolve()), "files": files, "mode": mode}))
    except (OSError, ValueError, RecursionError) as exc:
        raise ResolverError(f"{label} failed: {exc}") from exc
    if not isinstance(out, dict):
        raise ResolverError(f"{label} failed: not an object")
    return out


def guard_facts(root: Path, files: list[str]) -> dict[str, dict | None]:
    """The extractor's guard mode: for each file, the form of its functions that
    rowan2.guards checks for early-exit guards, or None for a file that does not
    parse. Only parses, so it is quick and needs no call resolution. Every failure
    is raised as ResolverError."""
    return _mode_facts(root, files, "guards", "guard facts")


def authz_facts(root: Path, files: list[str]) -> dict[str, dict | None]:
    """The extractor's authz mode: syntax-only route, middleware, unset-secret,
    and MCP listen facts for rowan2.authz.scan_ts(). Returns None for files that
    do not parse. Every failure is raised as ResolverError."""
    return _mode_facts(root, files, "authz", "authz facts")


def _run(request: dict) -> bytes:
    """The extractor's output for one request."""
    node, typescript = find_node(), find_typescript()
    data = json.dumps({**request, "typescript": str(typescript)})
    # The bundled runtime and Rowan's own extractor, list-form argv, no shell.
    proc = subprocess.Popen(  # noqa: S603
        [str(node), str(EXTRACTOR)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=TS_DIR,
        start_new_session=os.name != "nt",
    )
    try:
        stdout, stderr = proc.communicate(input=data.encode("utf-8"), timeout=TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        if os.name == "nt":
            proc.kill()
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                # macOS refuses a group holding a zombie; still stop the child itself.
                proc.kill()
        proc.wait()
        raise ResolverError(f"the TypeScript extractor gave no answer in {TIMEOUT}s") from exc
    if proc.returncode:
        tail = stderr.decode("utf-8", errors="replace").strip().splitlines()[-1:]
        raise ResolverError(f"the TypeScript extractor exited {proc.returncode}: {' '.join(tail)}")
    return stdout


def _extract(root: Path, files: list[str]) -> tuple[list[CallEdge], dict[str, dict], dict]:
    request = {"root": str(root), "files": files}
    out = json.loads(_run(request))
    edges = _edges(out["edges"], set(files))
    tables = {t["file"]: t for t in out["files"]}
    if not _well_formed(tables, set(files)) or not all(_ts_rows(t) for t in tables.values()):
        raise ValueError("malformed tables")
    return edges, tables, _deps(root, files, out["touched"], out["listed"])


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
            and how in (*HOWS, "override")
        ):
            raise ValueError("malformed edge")
        out.append(CallEdge(*row))
    return sorted(out, key=_order)


_SHAPES = {  # table -> the type of each field in one row
    "funcs": (str, str, int, (str, type(None)), list),
    "params": (int, str, str),
    "variadic": (str, str),
    "calls": (int, int, int, int, (str, type(None)), (str, type(None)), list, bool),
    "returns": (int, int, str),
    "spans": (int, int, str),
    "stores": (int, int, int, str, (str, type(None)), (list, type(None)), str, str),
    "tools": (int, int, int, int, list),
}
_TOOL = (str, int, int, str, str, str, str)  # one tool of a "tools" row


def _is_prop_sinks(rows) -> bool:
    return isinstance(rows, list) and all(
        isinstance(r, list)
        and len(r) == 3
        and type(r[0]) is int
        and type(r[1]) is int
        and isinstance(r[2], str)
        for r in rows
    )


def _is_var_fields(rows) -> bool:
    return isinstance(rows, list) and all(
        isinstance(r, list)
        and len(r) == 2
        and isinstance(r[0], str)
        and isinstance(r[1], list)
        and all(isinstance(f, str) for f in r[1])
        for r in rows
    )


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
                if name == "stores" and not all(isinstance(x, str) for x in row[5] or []):
                    return False
                if name == "tools" and not all(
                    isinstance(t, list)
                    and len(t) == len(_TOOL)
                    and all(type(v) is k for v, k in zip(t, _TOOL, strict=True))
                    for t in row[4]
                ):
                    return False
    return True


def _ts_rows(table: dict) -> bool:
    """Validate the TypeScript/JavaScript-only `objects`, `fn_fields`, and `mcp_sources` tables."""
    objects = table.get("objects")
    fn_fields = table.get("fn_fields")
    mcp_sources = table.get("mcp_sources")
    if not isinstance(objects, list) or not isinstance(fn_fields, list):
        return False
    if mcp_sources is not None and not (
        isinstance(mcp_sources, list)
        and all(isinstance(s, list) and len(s) == 2 and type(s[0]) is int and type(s[1]) is int for s in mcp_sources)
    ):
        return False
    for row in objects:
        if not (
            isinstance(row, list)
            and len(row) == 3
            and type(row[0]) is int
            and type(row[1]) is int
            and isinstance(row[2], list)
            and all(
                isinstance(e, list)
                and len(e) == 3
                and isinstance(e[0], str)
                and type(e[1]) is int
                and type(e[2]) is int
                for e in row[2]
            )
        ):
            return False
    for row in fn_fields:
        if not (isinstance(row, list) and len(row) == 4 and isinstance(row[0], str)):
            return False
        if not (
            isinstance(row[1], list)
            and all(
                isinstance(s, list) and len(s) == 4 and all(type(x) is int for x in s)
                for s in row[1]
            )
        ):
            return False
        if not (
            isinstance(row[2], list)
            and all(
                isinstance(p, list)
                and len(p) == 6
                and isinstance(p[0], str)
                and type(p[1]) is bool
                and isinstance(p[2], list)
                and all(
                    isinstance(c, list) and len(c) == 3 and all(type(x) is int for x in c)
                    for c in p[2]
                )
                and type(p[3]) is bool
                and _is_prop_sinks(p[4])
                and _is_var_fields(p[5])
                for p in row[2]
            )
        ):
            return False
        if not (
            isinstance(row[3], list)
            and all(
                isinstance(r, list)
                and len(r) == 5
                and type(r[0]) is int
                and type(r[1]) is int
                and isinstance(r[2], str)
                and _is_prop_sinks(r[3])
                and _is_var_fields(r[4])
                for r in row[3]
            )
        ):
            return False
    return True


# ---------------------------------------------------------------------------
# Cache: the whole repo's edges and tables, reused only when nothing they depend on
# changed: every source file, the extractor, the compiler, Node and this module (the
# env), and every other path the compiler touched last time (the deps). The deps are
# what the extractor saw it read or probe, so they follow tsconfig extends chains,
# package configs, package.json files and type declarations in node_modules at any
# depth or above the repo, and a probe that found nothing is kept as "missing" so a
# file appearing there is seen. That set is bounded by what one compile reads, where
# fingerprinting all of node_modules is not. Any difference is a full miss.
# ---------------------------------------------------------------------------

RESOLVER = opengrep._source_hash(Path(__file__))

_DEPS: dict[Path, dict[str, str]] = {}  # root -> deps of its last resolve_calls


def _cached(root: Path, files: list[str]) -> tuple[list[CallEdge], dict[str, dict], dict]:
    store = _store(root)
    if store is None:
        return _extract(root, files)
    env = _env(root, files)
    old = _load(store, env, set(files))
    if old is not None:
        return old
    edges, tables, deps = _extract(root, files)
    rows = [list(astuple(e)) for e in edges]
    _save(store, {"env": env, "deps": deps, "edges": rows, "tables": tables})
    return edges, tables, deps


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
    return {
        "format": CACHE_FORMAT,
        "resolver": RESOLVER,
        "extractor": _sha256(EXTRACTOR),
        "typescript": [str(typescript), _sha256(typescript)],
        "node": [str(node), _node_version(node)],
        "tree": {rel: _sha256(root / rel) for rel in files},
    }


def _deps(root: Path, files: list[str], touched: list, listed: list) -> dict[str, str]:
    """{key: state} for what the compiler touched, source files left out (the env has
    them): an absolute path for each file or directory it read or probed, and
    "ls <dir>" for each directory it listed (automatic @types discovery does)."""
    if not all(isinstance(p, str) for p in [*touched, *listed]):
        raise ValueError("malformed paths")
    sources = {str(root / rel) for rel in files}
    return _current([p for p in touched if p not in sources] + [f"ls {d}" for d in listed])


def _current(keys) -> dict[str, str]:
    return {k: _listing(k[3:]) if k.startswith("ls ") else path_state(k) for k in keys}


def _listing(directory: str) -> str:
    """The subdirectory names in `directory`, as the compiler's getDirectories sees them."""
    try:
        with os.scandir(directory) as it:
            return "\n".join(sorted(e.name for e in it if e.is_dir()))
    except OSError:
        return "missing"


def path_state(path: str | Path) -> str:
    """One path as a reader would find it: missing, a directory, a special file, or a
    regular file's real path and sha256. A special file is never read: a FIFO would
    block and /dev/zero never ends. The file is opened once, without blocking, and
    checked on the open descriptor, so it cannot be swapped between check and read."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(path, flags)
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except OSError as exc:
        return f"unreadable {exc.errno}"
    try:
        mode = os.fstat(fd).st_mode
        if stat.S_ISDIR(mode):
            return f"dir {os.path.realpath(path)}"
        if not stat.S_ISREG(mode):
            return "special"
        h = hashlib.sha256()
        while chunk := os.read(fd, 1 << 20):
            h.update(chunk)
    finally:
        os.close(fd)
    return f"file {os.path.realpath(path)} {h.hexdigest()}"


def _node_version(node: Path) -> str:
    try:
        proc = subprocess.run(  # noqa: S603 (the runtime itself, no shell)
            [str(node), "--version"], capture_output=True, text=True, timeout=60
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return proc.stdout.strip() or "unknown"


def _load(store: Path, env: dict, files: set[str]) -> tuple[list[CallEdge], dict, dict] | None:
    try:
        data = json.loads(store.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("env") != env:
        return None
    rows, tables, deps = data.get("edges"), data.get("tables"), data.get("deps")
    if not (isinstance(rows, list) and isinstance(tables, dict) and isinstance(deps, dict)):
        return None
    if (
        _current(deps) != deps
        or not _well_formed(tables, files)
        or not all(_ts_rows(t) for t in tables.values())
    ):
        return None
    try:
        return _edges(rows, files), tables, deps
    except ValueError:
        return None


if __name__ == "__main__":  # rowan2.resolve_ts <root>: the edges, one per line
    for edge in resolve_calls(Path(sys.argv[1]))[0]:
        print(*astuple(edge))
