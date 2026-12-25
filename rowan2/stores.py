"""Named stores: where a repo writes values that a later, unrelated read gets back.

Second-order taint has no call edge: a request handler writes a model field, a
worker reads it back. rowan2.crossfile pairs the two by key, and this module finds
the writes and reads and their keys from the AST, using the shapes in
specs/stores.yaml. Opengrep then decides what is tainted: the write sites become
sinks and the read sites sources, matched back here by byte offset.

A key is (kind, scope, names). The scope is the model class, the vector collection,
the graph's state class, the task or tool name or the route ("POST /api/run"); the
names are the field, the state key, the parameter or the request field. None means
the code does not say (a dynamic key, an unresolved class), and pairing it with
anything of the same kind is a guess (`match`).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

# The roles each kind takes in a spec's `shapes`. Regex roles say so.
ROLES = {
    "orm": {
        "fields",  # regexes: a class-body call or annotation head declaring a field
        "managers",  # Model.<manager> yields instances (objects, query)
        "queries",  # session methods whose first argument is the model or select(Model)
        "writes",  # methods on a model chain that write fields by keyword
    },
    "vector": {
        "stores",  # regexes: a call building a store; its target is a store receiver
        "writes",  # write methods on a store receiver
        "reads",  # read methods on a store receiver
        "any_writes",  # write methods specific enough for any receiver
        "any_reads",  # read methods specific enough for any receiver
        "derive",  # methods returning a view of the same store (as_retriever)
        "keys",  # keyword arguments of a store build naming the collection
    },
    "graph_state": {
        "imports",  # module prefix a graph-building module imports
        "nodes",  # method registering a node function
        "updates",  # call writing state through update=
        "invokes",  # methods of a compiled graph that take its input dict
        "compile",  # method returning a compiled graph
    },
    "queue": {
        "tasks",  # regexes: a decorator (or its callee) marking a task function
        "sends",  # dispatch by task name: (name, args, kwargs)
        "enqueues",  # dispatch on the task function itself
    },
    "mcp_tool": {
        "servers",  # regexes: a qualified call building an MCP server receiver
        "decorators",  # decorator methods registering a tool on a server receiver
        "registers",  # methods registering a tool function on a server receiver
        "calls",  # client methods dispatching a tool call by name and arguments
    },
    "cache": {
        "stores",  # regexes: a qualified call or type building a cache receiver
        "imports",  # regexes: a qualified imported object that is a cache receiver
        "writes",  # methods writing (key, value): set, setnx, put, add, setdefault, hset
        "timed_writes",  # methods writing (key, ttl, value): setex, psetex
        "reads",  # methods reading (key): get, getdel, getex, pop, hget
    },
    "http_route": {
        "requests",  # flask.request attributes (and methods) holding the body or query
        "modules",  # HTTP client modules whose functions send a request: requests.post
        "clients",  # qualified calls building a client object: httpx.Client
        "methods",  # client functions and methods named for the HTTP method they send
        "bodies",  # keyword arguments holding the request body: json, data
    },
    "sql": {
        "executes",  # methods running one SQL statement with its parameters: execute
        "fetch_one",  # cursor methods returning one row: fetchone
        "fetch_many",  # cursor methods returning a list of rows: fetchall, fetchmany
    },
    "dict_cache": {
        "writes",  # dict write methods: setdefault, update
        "reads",  # dict read methods: get, pop
    },
    "file": {
        "opens",  # file open calls: open, io.open
        "writes",  # file write methods: write, writelines, write_text, write_bytes
        "reads",  # file read methods: read, readline, readlines, read_text, read_bytes
    },
}

SPEC_PATH = Path(__file__).resolve().parent / "specs" / "stores.yaml"
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


class Store(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]*$")]
    kind: Literal[
        "orm",
        "vector",
        "graph_state",
        "queue",
        "mcp_tool",
        "cache",
        "http_route",
        "sql",
        "dict_cache",
        "file",
    ]
    reason: Annotated[str, Field(min_length=1)]
    shapes: dict[str, list[str]]

    @model_validator(mode="after")
    def _roles(self):
        if set(self.shapes) != ROLES[self.kind]:
            raise ValueError(
                f"store {self.id}: {self.kind} shapes must be {sorted(ROLES[self.kind])}"
            )
        for role in ("fields", "stores", "tasks", "servers", "imports"):
            if self.kind == "graph_state" and role == "imports":
                continue
            for regex in self.shapes.get(role, []):
                re.compile(regex)
        return self


def load_stores(path: Path = SPEC_PATH) -> list[Store]:
    """The store specs, or none when the file does not exist."""
    if not path.exists():
        return []
    stores = [Store(**s) for s in yaml.safe_load(path.read_text(encoding="utf-8"))["stores"]]
    ids = [s.id for s in stores]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"duplicate store ids: {dupes}")
    return stores


@dataclass(frozen=True, order=True)
class Key:
    kind: str
    scope: str | None  # None: not known; "?Name": a class known by bare name only
    names: frozenset[str] | None  # None: not known
    # Each qualified model maps to one table per scan, so leaving table out of
    # equality keeps existing Key comparisons and hashing unchanged.
    table: str | None = field(default=None, compare=False)

    def __str__(self) -> str:
        names = "|".join(sorted(self.names)) if self.names is not None else "?"
        return f"{self.scope or '?'}[{names}]"


def match(write: Key, read: Key) -> str | None:
    """ "exact" when the keys are the same store, "guess" when they may be (one side's
    scope or names are not known), None when they are different stores."""
    if write.kind != read.kind:
        if {write.kind, read.kind} != {"orm", "sql"}:
            return None
        orm_key, sql_key = (write, read) if write.kind == "orm" else (read, write)
        if not orm_key.table or not sql_key.scope or orm_key.table != sql_key.scope:
            return None
        guess = orm_key.scope is None or orm_key.scope.startswith("?")
        if orm_key.names is None or sql_key.names is None:
            guess = True
        elif not ({n.lower() for n in orm_key.names} & {n.lower() for n in sql_key.names}):
            return None
        return "guess" if guess else "exact"
    guess = False
    if write.scope is None or read.scope is None:
        guess = True
    elif write.scope != read.scope:
        a, b = write.scope, read.scope
        if not (a.startswith("?") or b.startswith("?")):
            return None
        if a.rsplit(".", 1)[-1].lstrip("?") != b.rsplit(".", 1)[-1].lstrip("?"):
            return None
        guess = True
    if write.names is None or read.names is None:
        guess = True
    elif not write.names & read.names:
        return None
    return "guess" if guess else "exact"


@dataclass(frozen=True, order=True)
class Access:
    """One write or read of a store. For a write, the span is the value written; for
    a read, the expression (or parameter) that yields the stored value. `shape` and
    `name` say which generated Opengrep pattern matches it (`sink_patterns`)."""

    file: str
    start: int
    end: int
    line: int
    key: Key
    store: str
    shape: str
    name: str = ""


# ---------------------------------------------------------------------------
# Modules and names
# ---------------------------------------------------------------------------


def _dotted(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _literal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


@dataclass
class _Module:
    rel: str
    name: str
    tree: ast.Module
    starts: list[int]  # byte offset of each line
    imports: dict[str, str] = field(default_factory=dict)  # local name -> dotted target
    defs: dict[str, ast.AST] = field(default_factory=dict)  # module-level def/class
    consts: dict[str, str] = field(default_factory=dict)  # module-level NAME = "..."

    def span(self, node: ast.AST) -> tuple[int, int]:
        return (
            self.starts[node.lineno - 1] + node.col_offset,
            self.starts[node.end_lineno - 1] + node.end_col_offset,
        )

    def string(self, node: ast.AST | None) -> str | None:
        """A string literal, or a module constant holding one."""
        if isinstance(node, ast.Name):
            return self.consts.get(node.id)
        return _literal(node)


def _parse(root: Path, rel: str) -> _Module | None:
    from rowan2 import opengrep  # here: opengrep imports rules, which imports this module

    data = opengrep.read_source(root / rel, root)
    tree = None if data is None else opengrep.parse_python(data)
    if tree is None:
        return None
    # ast ends a line at \r\n, \r or \n, as crossfile's line tables do
    starts = [0] + [m.end() for m in re.finditer(rb"\r\n|\r|\n", data)]
    parts = list(Path(rel).with_suffix("").parts)  # as rowan2.resolve_py names modules
    name = ".".join(parts[:-1] if parts and parts[-1] == "__init__" else parts)
    mod = _Module(rel, name, tree, starts)
    package = mod.name if rel.endswith("__init__.py") else mod.name.rpartition(".")[0]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    mod.imports[a.asname] = a.name
                else:
                    head = a.name.split(".")[0]
                    mod.imports[head] = head
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = package.split(".") if package else []
                parts = parts[: max(0, len(parts) - (node.level - 1))] if node.level > 1 else parts
                base = ".".join([*parts, *([base] if base else [])])
            for a in node.names:
                if a.name != "*":
                    mod.imports[a.asname or a.name] = f"{base}.{a.name}" if base else a.name
    for node in tree.body:
        if isinstance(node, (*_FUNCS, ast.ClassDef)):
            mod.defs[node.name] = node
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and _literal(node.value) is not None:
                mod.consts[target.id] = _literal(node.value)
    return mod


def _body_nodes(func: ast.AST):
    """Every node in a function, not descending into nested functions or classes."""
    todo = list(ast.iter_child_nodes(func))
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, (*_FUNCS, ast.ClassDef, ast.Lambda)):
            todo.extend(ast.iter_child_nodes(node))


def _functions(tree: ast.AST):
    """(function, enclosing class or None) for every function in a module."""
    todo: list[tuple[ast.AST, ast.ClassDef | None]] = [(tree, None)]
    while todo:
        node, cls = todo.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _FUNCS):
                yield child, cls
                todo.append((child, None))
            elif isinstance(child, ast.ClassDef):
                todo.append((child, child))
            else:
                todo.append((child, cls))


def _positional(func: ast.AST, skip_self: bool) -> list[ast.arg]:
    params = [*func.args.posonlyargs, *func.args.args]
    return params[1:] if skip_self and params else params


class _Repo:
    def __init__(self, root: Path, files: list[str]):
        self.root = root
        self.mods: dict[str, _Module] = {}
        for rel in files:
            mod = _parse(root, rel)
            if mod is not None:
                self.mods[mod.name] = mod
        self.by_suffix: dict[str, list[str]] = {}
        for name in self.mods:
            parts = name.split(".")
            for i in range(1, len(parts)):
                self.by_suffix.setdefault(".".join(parts[i:]), []).append(name)

    def module(self, dotted: str) -> _Module | None:
        """The repo module a dotted module name means. A src/ layout imports
        `pkg.mod` for the file at src/pkg/mod.py, so a unique suffix match counts."""
        if dotted in self.mods:
            return self.mods[dotted]
        found = self.by_suffix.get(dotted, [])
        return self.mods[found[0]] if len(found) == 1 else None

    def qualify(self, mod: _Module, expr: ast.AST | None) -> str | None:
        """The dotted name a Name or Attribute expression refers to, through the
        module's imports and top-level definitions."""
        dotted = _dotted(expr)
        if dotted is None:
            return None
        head, _, rest = dotted.partition(".")
        if head in mod.defs:
            base = f"{mod.name}.{head}"
        elif head in mod.imports:
            base = mod.imports[head]
        else:
            return None
        return f"{base}.{rest}" if rest else base

    def canonical(self, qualified: str | None) -> str | None:
        """A qualified module-level name with its module named as the repo names it."""
        if not qualified or "." not in qualified:
            return qualified
        modname, _, name = qualified.rpartition(".")
        mod = self.module(modname)
        return f"{mod.name}.{name}" if mod else qualified

    def definition(self, qualified: str | None) -> tuple[_Module, ast.AST] | None:
        """The repo module and top-level def or class a qualified name names."""
        if not qualified or "." not in qualified:
            return None
        modname, _, name = qualified.rpartition(".")
        mod = self.module(modname)
        if mod is None or name not in mod.defs:
            return None
        return mod, mod.defs[name]


DEFAULT_MCP_SERVERS: tuple[str, ...] = (
    r"^(fastmcp(\.\w+)*|mcp\.server(\.\w+)*)\.(FastMCP|Server)$",
)


def unwrap_annotation(ann: ast.AST | None, *, parse_strings: bool = True) -> ast.AST | None:
    """Unwrap Annotated / Optional / Union[..., None] / T | None and string forward refs."""
    node = ann
    for _ in range(4):
        if node is None:
            return None
        if parse_strings and isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
                continue
            except SyntaxError:
                return None
        if isinstance(node, ast.Subscript):
            head = _dotted(node.value) or ""
            name = head.rpartition(".")[2]
            if name == "Annotated":
                if isinstance(node.slice, ast.Tuple) and node.slice.elts:
                    node = node.slice.elts[0]
                    continue
                return None
            if name == "Optional":
                node = node.slice
                continue
            if name == "Union" and isinstance(node.slice, ast.Tuple):
                non_none = [
                    e
                    for e in node.slice.elts
                    if not (isinstance(e, ast.Constant) and e.value is None)
                ]
                node = non_none[0] if len(non_none) == 1 else None
                continue
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            non_none = [
                s
                for s in (node.left, node.right)
                if not (isinstance(s, ast.Constant) and s.value is None)
            ]
            node = non_none[0] if len(non_none) == 1 else None
            continue
        break
    return node


def served_tool_name(call: ast.Call | None, default: str) -> str:
    """The tool name passed to `mcp.tool(...)` / `mcp.add_tool(...)`, else `default`."""
    if call is None:
        return default
    for kw in call.keywords:
        if (
            kw.arg == "name"
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
        ):
            return kw.value.value
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    return default


def _is_staticmethod(func: ast.AST) -> bool:
    return any(
        (isinstance(d, ast.Name) and d.id == "staticmethod")
        or (isinstance(d, ast.Attribute) and d.attr == "staticmethod")
        for d in getattr(func, "decorator_list", ())
    )


def _walk_scope_nodes(node: ast.AST):
    """Yield nodes in lexical (source) order inside a scope, without descending into
    nested defs, classes, or lambdas."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (*_FUNCS, ast.ClassDef, ast.Lambda)):
            continue
        yield child
        yield from _walk_scope_nodes(child)


def scan_tool_registrations(
    repo: _Repo,
    server_patterns: list[re.Pattern[str]],
    pydantic_ai_ctors: frozenset[str] = frozenset(),
) -> tuple[
    dict[tuple[str, int], str],
    list[tuple[_Module, ast.AST, bool, str]],
    list[tuple[str, int, int, str]],
]:
    """Scan Python modules in `repo` for MCP server and Pydantic AI agent tool
    registrations: direct decorators (`@mcp.tool()`), indirect decorator calls
    (`mcp.tool(...)(fn)`), single-call form (`mcp.tool(fn)`), `mcp.add_tool(fn)` /
    `mcp.add_tool(Tool.from_function(fn))`, local/annotated server bindings, and
    interprocedural `register_tools(mcp)` parameter propagation.

    Returns `(mcp_served_names, tool_targets, llm_calls)`:
    - `mcp_served_names`: `(rel, fn_lineno) -> served_tool_name` for FastMCP/MCP tools.
    - `tool_targets`: list of `(target_mod, target_func, is_method, skip_type)`.
    - `llm_calls`: list of `(rel, start, end, attr_name)` for Pydantic AI run calls.
    """

    def ctor_kind(mod: _Module, expr: ast.AST | None) -> str | None:
        ctor = repo.qualify(mod, expr)
        if not ctor:
            return None
        if any(r.match(ctor) for r in server_patterns):
            return "mcp"
        if ctor in pydantic_ai_ctors:
            return "pydantic_ai"
        return None

    def record(table: dict, multi: set, key, kind: str | None) -> None:
        if key in multi:
            return
        if kind is None or (key in table and table[key] != kind):
            multi.add(key)
            table.pop(key, None)
        else:
            table[key] = kind

    # Walk modules in source order capturing every function with its enclosing scope.
    scopes: list[tuple[_Module, ast.AST | None, ast.ClassDef | None]] = []
    funcs_with_parent: list[tuple[_Module, ast.AST, ast.AST | None, ast.ClassDef | None]] = []

    def collect_scopes(
        mod: _Module, node: ast.AST, parent_func: ast.AST | None, parent_cls: ast.ClassDef | None
    ) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _FUNCS):
                funcs_with_parent.append((mod, child, parent_func, parent_cls))
                scopes.append((mod, child, parent_cls))
                collect_scopes(mod, child, child, None)
            elif isinstance(child, ast.ClassDef):
                collect_scopes(mod, child, parent_func, child)
            else:
                collect_scopes(mod, child, parent_func, parent_cls)

    objs: dict[str, str] = {}
    multi: set[str] = set()
    func_locals: dict[tuple[str, ast.AST], dict[str, str]] = {}
    func_multi: dict[tuple[str, ast.AST], set[str]] = {}
    func_assigned: dict[tuple[str, ast.AST], set[str]] = {}
    scope_calls: list[tuple[_Module, ast.AST | None, ast.ClassDef | None, ast.Call]] = []
    has_inline_ctor = False

    for mod in repo.mods.values():
        scopes.append((mod, None, None))
        collect_scopes(mod, mod.tree, None, None)
        for node in _walk_scope_nodes(mod.tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
                if isinstance(target, ast.Name):
                    kind = ctor_kind(mod, value.func) if isinstance(value, ast.Call) else None
                    record(objs, multi, f"{mod.name}.{target.id}", kind)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                if isinstance(node.target, ast.Name):
                    kind = (
                        ctor_kind(mod, node.value.func)
                        if isinstance(node.value, ast.Call)
                        else None
                    )
                    record(objs, multi, f"{mod.name}.{node.target.id}", kind)
            elif isinstance(node, ast.Call):
                scope_calls.append((mod, None, None, node))
                if ctor_kind(mod, node.func) is not None:
                    has_inline_ctor = True

    for mod, func, _, _ in funcs_with_parent:
        fkey = (mod.rel, func)
        locals_map: dict[str, str] = {}
        bad: set[str] = set()
        assigned: set[str] = set()
        for p in (*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs):
            if p.annotation is not None:
                k = ctor_kind(mod, unwrap_annotation(p.annotation))
                if k is not None:
                    record(locals_map, bad, p.arg, k)
        for node in _walk_scope_nodes(func):
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
                if isinstance(target, ast.Name):
                    assigned.add(target.id)
                    kind = ctor_kind(mod, value.func) if isinstance(value, ast.Call) else None
                    record(locals_map, bad, target.id, kind)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                if isinstance(node.target, ast.Name):
                    assigned.add(node.target.id)
                    kind = (
                        ctor_kind(mod, node.value.func)
                        if isinstance(node.value, ast.Call)
                        else None
                    )
                    record(locals_map, bad, node.target.id, kind)
            elif isinstance(node, ast.Call):
                scope_calls.append((mod, func, None, node))
                if ctor_kind(mod, node.func) is not None:
                    has_inline_ctor = True
        if locals_map:
            func_locals[fkey] = locals_map
        if bad:
            func_multi[fkey] = bad
        if assigned:
            func_assigned[fkey] = assigned

    if not objs and not func_locals and not has_inline_ctor:
        return {}, [], []

    # Attach enclosing class to method scopes for self.<method> resolution.
    class_of_func = {(mod.rel, fn): cls for mod, fn, _, cls in funcs_with_parent}

    def resolve_kind(mod: _Module, expr: ast.AST | None) -> str | None:
        if isinstance(expr, ast.Name):
            local_mod_key = f"{mod.name}.{expr.id}"
            if local_mod_key in multi:
                return None
            if local_mod_key in objs:
                return objs[local_mod_key]
        cur_mod, cur_expr = mod, expr
        for _ in range(4):
            qual = repo.canonical(repo.qualify(cur_mod, cur_expr))
            if not qual:
                return None
            if qual in objs:
                return objs[qual]
            modname, _, name = qual.rpartition(".")
            next_mod = repo.module(modname) if modname else None
            if next_mod is None or name not in next_mod.imports:
                return None
            cur_mod = next_mod
            cur_expr = ast.Name(id=name)
        return None

    def expr_kind(
        mod: _Module,
        expr: ast.AST | None,
        local_map: dict[str, str],
        bad: set[str],
        assigned: set[str],
    ) -> str | None:
        if isinstance(expr, ast.Name):
            if expr.id in bad:
                return None
            if expr.id in local_map:
                return local_map[expr.id]
            if expr.id in assigned:
                return None  # local assignment shadows any module-level server
        if isinstance(expr, ast.Call):
            direct = ctor_kind(mod, expr.func)
            if direct is not None:
                return direct
        return resolve_kind(mod, expr)

    def resolve_fn(
        mod: _Module,
        enclosing_func: ast.AST | None,
        enclosing_cls: ast.ClassDef | None,
        expr: ast.AST,
    ) -> tuple[_Module, ast.AST, bool] | None:
        if isinstance(expr, ast.Name):
            if enclosing_func is not None:
                for child in ast.iter_child_nodes(enclosing_func):
                    if isinstance(child, _FUNCS) and child.name == expr.id:
                        return mod, child, False
            local_def = mod.defs.get(expr.id)
            if isinstance(local_def, _FUNCS):
                return mod, local_def, False
            found = repo.definition(repo.qualify(mod, expr))
            if found and isinstance(found[1], _FUNCS):
                return found[0], found[1], False
            return None
        if isinstance(expr, ast.Attribute):
            if (
                isinstance(expr.value, ast.Name)
                and expr.value.id == "self"
                and enclosing_cls is not None
            ):
                for item in enclosing_cls.body:
                    if isinstance(item, _FUNCS) and item.name == expr.attr:
                        return mod, item, not _is_staticmethod(item)
            qual = repo.qualify(mod, expr)
            found = repo.definition(qual)
            if found and isinstance(found[1], _FUNCS):
                return found[0], found[1], False
            if qual and "." in qual:
                owner_qual, _, method_name = qual.rpartition(".")
                owner = repo.definition(owner_qual)
                if owner and isinstance(owner[1], ast.ClassDef):
                    for item in owner[1].body:
                        if isinstance(item, _FUNCS) and item.name == method_name:
                            return owner[0], item, not _is_staticmethod(item)
        return None

    # Interprocedural parameter propagation for helper functions such as register_tools(mcp).
    for _ in range(3):
        changed = False
        for mod, caller_func, _, call in scope_calls:
            if not call.args and not call.keywords:
                continue
            caller_cls = class_of_func.get((mod.rel, caller_func)) if caller_func else None
            ckey = (mod.rel, caller_func) if caller_func is not None else None
            local_map = func_locals.get(ckey, {}) if ckey else {}
            bad = func_multi.get(ckey, set()) if ckey else set()
            assigned = func_assigned.get(ckey, set()) if ckey else set()
            callee = resolve_fn(mod, caller_func, caller_cls, call.func)
            if callee is None:
                continue
            callee_mod, callee_func, is_method = callee
            params = _positional(callee_func, is_method)
            tkey = (callee_mod.rel, callee_func)
            tbad = func_multi.setdefault(tkey, set())
            tmap = func_locals.setdefault(tkey, {})
            bindings: list[tuple[str, ast.AST]] = []
            for idx, arg in enumerate(call.args):
                if isinstance(arg, ast.Starred):
                    break
                if idx < len(params):
                    bindings.append((params[idx].arg, arg))
            for kw in call.keywords:
                if kw.arg:
                    bindings.append((kw.arg, kw.value))
            for pname, arg in bindings:
                if pname in tbad:
                    continue
                k = expr_kind(mod, arg, local_map, bad, assigned)
                if k is None:
                    continue
                if pname in tmap:
                    if tmap[pname] != k:
                        tbad.add(pname)
                        tmap.pop(pname, None)
                        changed = True
                else:
                    tmap[pname] = k
                    changed = True
        if not changed:
            break

    def pick_arg(call: ast.Call, names: tuple[str, ...]) -> ast.AST | None:
        if call.args and not isinstance(call.args[0], ast.Starred):
            return call.args[0]
        for kw in call.keywords:
            if kw.arg in names:
                return kw.value
        return None

    mcp_names: dict[tuple[str, int], str] = {}
    targets: list[tuple[_Module, ast.AST, bool, str]] = []
    llm_calls: list[tuple[str, int, int, str]] = []

    def scope_env(mod: _Module, func: ast.AST | None):
        if func is None:
            return {}, set(), set()
        fkey = (mod.rel, func)
        return (
            func_locals.get(fkey, {}),
            func_multi.get(fkey, set()),
            func_assigned.get(fkey, set()),
        )

    def is_same_file_obj(
        mod: _Module, expr: ast.AST, local_map: dict[str, str], assigned: set[str]
    ) -> bool:
        return (
            isinstance(expr, ast.Name)
            and f"{mod.name}.{expr.id}" in objs
            and expr.id not in local_map
            and expr.id not in assigned
        )

    # 1. Decorated functions: decorator runs in the enclosing function's scope.
    for mod, func, parent_func, parent_cls in funcs_with_parent:
        local_map, bad, assigned = scope_env(mod, parent_func)
        for dec in func.decorator_list:
            call = dec if isinstance(dec, ast.Call) else None
            callee = call.func if call else dec
            if not isinstance(callee, ast.Attribute):
                continue
            kind = expr_kind(mod, callee.value, local_map, bad, assigned)
            covered_in_file = parent_func is None and is_same_file_obj(
                mod, callee.value, local_map, assigned
            )
            if kind == "mcp" and callee.attr in ("tool", "call_tool"):
                if not covered_in_file:
                    targets.append(
                        (
                            mod,
                            func,
                            parent_cls is not None and not _is_staticmethod(func),
                            "Context",
                        )
                    )
                if callee.attr == "tool":
                    mcp_names.setdefault((mod.rel, func.lineno), served_tool_name(call, func.name))
            elif kind == "pydantic_ai" and callee.attr in ("tool", "tool_plain"):
                if not covered_in_file:
                    targets.append(
                        (
                            mod,
                            func,
                            parent_cls is not None and not _is_staticmethod(func),
                            "RunContext",
                        )
                    )

    # 2. Indirect registrations and pydantic_ai run calls across all scopes.
    for mod, func, _, node in scope_calls:
        cls = class_of_func.get((mod.rel, func)) if func else None
        local_map, bad, assigned = scope_env(mod, func)

        # Indirect decorator call: mcp.tool(...)(fn) / agent.tool(...)(fn)
        if (
            isinstance(node.func, ast.Call)
            and isinstance(node.func.func, ast.Attribute)
            and len(node.args) == 1
        ):
            inner_attr = node.func.func
            kind = expr_kind(mod, inner_attr.value, local_map, bad, assigned)
            if (kind == "mcp" and inner_attr.attr in ("tool", "call_tool")) or (
                kind == "pydantic_ai" and inner_attr.attr in ("tool", "tool_plain")
            ):
                skip = "Context" if kind == "mcp" else "RunContext"
                target = resolve_fn(mod, func, cls, node.args[0])
                if target is not None:
                    tmod, tfn, is_method = target
                    targets.append((tmod, tfn, is_method, skip))
                    if kind == "mcp" and inner_attr.attr == "tool":
                        mcp_names.setdefault(
                            (tmod.rel, tfn.lineno), served_tool_name(node.func, tfn.name)
                        )
            continue

        if not isinstance(node.func, ast.Attribute):
            continue
        kind = expr_kind(mod, node.func.value, local_map, bad, assigned)
        attr = node.func.attr

        # Direct decorator call: mcp.tool(fn, name="alias") / agent.tool(fn)
        if attr in ("tool", "tool_plain") and kind in ("mcp", "pydantic_ai"):
            if node.args and not isinstance(node.args[0], ast.Starred):
                target = resolve_fn(mod, func, cls, node.args[0])
                if target is not None:
                    tmod, tfn, is_method = target
                    skip = "Context" if kind == "mcp" else "RunContext"
                    targets.append((tmod, tfn, is_method, skip))
                    if kind == "mcp" and attr == "tool":
                        mcp_names.setdefault(
                            (tmod.rel, tfn.lineno), served_tool_name(node, tfn.name)
                        )
        # Programmatic mcp.add_tool(fn) / mcp.add_tool(Tool.from_function(fn)):
        # record served names for entries.py without changing store-only tool_param contracts.
        elif attr == "add_tool" and kind == "mcp":
            arg = pick_arg(node, ("fn", "func", "tool"))
            inner_call = None
            if (
                isinstance(arg, ast.Call)
                and isinstance(arg.func, ast.Attribute)
                and arg.func.attr == "from_function"
            ):
                inner_call = arg
                arg = pick_arg(arg, ("fn", "func"))
            if arg is not None:
                target = resolve_fn(mod, func, cls, arg)
                if target is not None:
                    tmod, tfn, _ = target
                    name = served_tool_name(node, "")
                    if not name:
                        name = served_tool_name(inner_call, tfn.name)
                    mcp_names.setdefault((tmod.rel, tfn.lineno), name)
        # Pydantic AI run calls returning LLM output (skip same-file module-level objs).
        elif attr in ("run", "run_sync", "run_stream") and kind == "pydantic_ai":
            if not is_same_file_obj(mod, node.func.value, local_map, assigned):
                start, end = mod.span(node)
                llm_calls.append((mod.rel, start, end, attr))

    return mcp_names, targets, llm_calls


# ---------------------------------------------------------------------------
# The index
# ---------------------------------------------------------------------------


class _Indexer:
    def __init__(self, repo: _Repo, stores: list[Store], foreign: list[Access] | None = None):
        self.repo = repo
        self.writes: list[Access] = []
        self.reads: list[Access] = []
        self.stores = stores
        self.foreign = foreign

    def add(
        self, out: list, mod: _Module, node: ast.AST, key: Key, store: Store, shape: str, name: str
    ) -> None:
        start, end = mod.span(node)
        out.append(Access(mod.rel, start, end, node.lineno, key, store.id, shape, name))

    def write(self, mod, node, key, store, shape, name=""):
        self.add(self.writes, mod, node, key, store, shape, name)

    def read(self, mod, node, key, store, shape, name=""):
        self.add(self.reads, mod, node, key, store, shape, name)

    def run(self) -> None:
        for store in self.stores:
            getattr(self, f"_{store.kind}")(store)

    # -- orm ------------------------------------------------------------------

    @staticmethod
    def _meta_db_table(mod: _Module, node: ast.ClassDef) -> str | None:
        for stmt in node.body:
            if not (isinstance(stmt, ast.ClassDef) and stmt.name == "Meta"):
                continue
            for inner in stmt.body:
                if isinstance(inner, ast.Assign) and len(inner.targets) == 1:
                    itarget, ivalue = inner.targets[0], inner.value
                elif isinstance(inner, ast.AnnAssign) and inner.value is not None:
                    itarget, ivalue = inner.target, inner.value
                else:
                    continue
                if isinstance(itarget, ast.Name) and itarget.id == "db_table":
                    if (raw := mod.string(ivalue)) is not None:
                        return _sql_name(raw)
        return None

    def _is_sqlmodel(
        self, declared: dict, sqlmodel_direct: set[str], qn: str, seen: frozenset = frozenset()
    ) -> bool:
        if qn in sqlmodel_direct:
            return True
        _, bases = declared.get(qn, (set(), []))
        for base in bases:
            if base == "SQLModel" or base.endswith(".SQLModel"):
                return True
            found = self._class_name(base, declared)
            if found and found not in seen:
                if self._is_sqlmodel(declared, sqlmodel_direct, found, seen | {qn}):
                    return True
        return False

    def _orm(self, store: Store) -> None:
        field_res = [re.compile(r) for r in store.shapes["fields"]]
        declared: dict[str, tuple[set[str], list[str]]] = {}  # class -> (fields, bases)
        declared_tables: dict[str, str | None] = {}
        annotated_fields: dict[str, set[str]] = {}
        sqlmodel_direct: set[str] = set()
        table_kw_classes: set[str] = set()
        for mod in self.repo.mods.values():
            for node in mod.tree.body:
                if not isinstance(node, ast.ClassDef):
                    continue
                names: set[str] = set()
                ann_names: set[str] = set()
                table: str | None = None
                for stmt in node.body:
                    if isinstance(stmt, ast.ClassDef) and stmt.name == "Meta":
                        continue
                    target, value, ann = None, None, None
                    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                        target, value = stmt.targets[0], stmt.value
                    elif isinstance(stmt, ast.AnnAssign):
                        target, value, ann = stmt.target, stmt.value, stmt.annotation
                    if not isinstance(target, ast.Name):
                        continue
                    if target.id == "__tablename__" and value is not None:
                        if (raw := mod.string(value)) is not None:
                            table = _sql_name(raw)
                        continue
                    callee = _dotted(value.func) if isinstance(value, ast.Call) else None
                    head = _dotted(ann.value if isinstance(ann, ast.Subscript) else ann)
                    if any(r.match(c) for r in field_res for c in (callee, head) if c):
                        names.add(target.id)
                    if ann is not None and not target.id.startswith("_"):
                        ann_names.add(target.id)
                if table is None:
                    table = self._meta_db_table(mod, node)
                bases = [q for b in node.bases if (q := self.repo.qualify(mod, b))]
                qn = f"{mod.name}.{node.name}"
                if any(b == "SQLModel" or b.endswith(".SQLModel") for b in bases):
                    sqlmodel_direct.add(qn)
                if any(
                    kw.arg == "table"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                ):
                    table_kw_classes.add(qn)
                declared[qn] = (names, bases)
                declared_tables[qn] = table
                annotated_fields[qn] = ann_names

        for qn in table_kw_classes if store.id == "sqlalchemy-model" else ():
            if not self._is_sqlmodel(declared, sqlmodel_direct, qn):
                continue
            if declared_tables[qn] is None:
                declared_tables[qn] = _sql_name(qn.rsplit(".", 1)[-1])
            # Include annotated fields from this class and any SQLModel base classes.
            stack = [qn]
            seen: set[str] = set()
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                declared[qn][0].update(annotated_fields.get(cur, ()))
                for base in declared.get(cur, (set(), []))[1]:
                    found = self._class_name(base, declared)
                    if found and self._is_sqlmodel(declared, sqlmodel_direct, found):
                        stack.append(found)

        models = {qn: f for qn in declared if (f := self._fields(declared, qn))}
        if not models:
            return
        tables = {
            qn: t for qn in models if (t := self._table(declared, declared_tables, qn)) is not None
        }
        bare: dict[str, list[str]] = {}
        for qn in models:
            bare.setdefault(qn.rsplit(".", 1)[-1], []).append(qn)
        for mod in self.repo.mods.values():
            for func, _ in _functions(mod.tree):
                _OrmFunction(self, mod, func, store, models, bare, tables).run()

    def _table(
        self, declared: dict, declared_tables: dict, qn: str, seen: frozenset = frozenset()
    ) -> str | None:
        """A model class's declared SQL table name, or a repo base class's if inherited."""
        table = declared_tables.get(qn)
        if table is not None:
            return table
        _, bases = declared.get(qn, (set(), []))
        for base in bases:
            found = self._class_name(base, declared)
            if found and found not in seen:
                inherited = self._table(declared, declared_tables, found, seen | {qn})
                if inherited is not None:
                    return inherited
        return None

    def _fields(self, declared: dict, qn: str, seen: frozenset = frozenset()) -> set[str]:
        """A model class's fields, its bases' included. A method, not a closure: a
        closure calling itself is a reference cycle, which kept every syntax tree of the
        repo alive until the garbage collector ran."""
        names, bases = declared.get(qn, (set(), []))
        out = set(names)
        for base in bases:
            found = self._class_name(base, declared)
            if found and found not in seen:
                out |= self._fields(declared, found, seen | {qn})
        return out

    def _class_name(self, qualified: str, classes) -> str | None:
        """The repo class a qualified name means, allowing a src/ layout prefix."""
        if qualified in classes:
            return qualified
        found = self.repo.definition(qualified)
        if found is None:
            return None
        qn = f"{found[0].name}.{found[1].name}"
        return qn if qn in classes else None

    # -- vector ---------------------------------------------------------------

    def _vector(self, store: Store) -> None:
        build = [re.compile(r) for r in store.shapes["stores"]]
        s = {role: set(names) for role, names in store.shapes.items()}

        def scope_of(mod: _Module, call: ast.Call) -> str | None:
            for kw in call.keywords:
                if kw.arg in s["keys"]:
                    return mod.string(kw.value)
            return mod.string(call.args[0]) if call.args else None

        def is_build(call: ast.AST) -> bool:
            callee = _dotted(call.func) if isinstance(call, ast.Call) else None
            return bool(callee) and any(r.match(callee) for r in build)

        # Receivers: names bound to a store, per module by their dotted text, and
        # module-level ones by qualified name so that importing modules find them.
        local: dict[str, dict[str, str | None]] = {m.name: {} for m in self.repo.mods.values()}
        shared: dict[str, str | None] = {}

        def receiver(mod: _Module, expr: ast.AST) -> tuple[bool, str | None]:
            """Whether expr is a known store, and its collection. A loop, not a call to
            itself: that would make the closure a reference cycle, keeping every syntax
            tree alive until the garbage collector ran."""
            while True:
                text = _dotted(expr)
                if text in local[mod.name]:
                    return True, local[mod.name][text]
                qualified = self.repo.canonical(self.repo.qualify(mod, expr))
                if qualified in shared:
                    return True, shared[qualified]
                if not (
                    isinstance(expr, ast.Call)
                    and isinstance(expr.func, ast.Attribute)
                    and expr.func.attr in s["derive"]
                ):
                    return False, None
                expr = expr.func.value

        for _ in range(2):  # a derived receiver may be assigned before its store
            for mod in self.repo.mods.values():
                for node in ast.walk(mod.tree):
                    if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
                        continue
                    target = _dotted(node.targets[0])
                    if target is None:
                        continue
                    if is_build(node.value):
                        found, scope = True, scope_of(mod, node.value)
                    else:
                        found, scope = receiver(mod, node.value)
                    if not found:
                        continue
                    names = local[mod.name]
                    # one name bound to two different collections: not known
                    names[target] = scope if names.get(target, scope) == scope else None
                    if node in mod.tree.body and "." not in target:
                        shared[f"{mod.name}.{target}"] = names[target]

        for mod in self.repo.mods.values():
            for node in ast.walk(mod.tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                    continue
                method = node.func.attr
                known, scope = receiver(mod, node.func.value)
                if is_build(node):
                    known, scope = True, scope_of(mod, node)
                if method in s["any_writes"] or (known and method in s["writes"]):
                    key = Key("vector", scope, frozenset({"*"}))
                    for i, arg in enumerate(node.args):
                        if not isinstance(arg, ast.Starred):
                            self.write(mod, arg, key, store, "arg", f"{method}#{i}")
                    for kw in node.keywords:
                        if kw.arg and not kw.arg.startswith("embedding"):
                            self.write(mod, kw.value, key, store, "kwarg", kw.arg)
                elif method in s["any_reads"] or (known and method in s["reads"]):
                    key = Key("vector", scope, frozenset({"*"}))
                    self.read(mod, node, key, store, "call", method)

    # -- graph_state ----------------------------------------------------------

    def _graph_state(self, store: Store) -> None:
        s = {role: set(names) for role, names in store.shapes.items()}

        def uses_graphs(mod: _Module) -> bool:
            return any(
                t == p or t.startswith(p + ".") for t in mod.imports.values() for p in s["imports"]
            )

        graph_mods = [m for m in self.repo.mods.values() if uses_graphs(m)]
        if not graph_mods:
            return
        nodes: set[tuple[str, int]] = set()  # (file, def line)
        compiled: set[str] = set()  # qualified module-level names of compiled graphs
        for mod in graph_mods:
            for node in ast.walk(mod.tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                if node.func.attr in s["nodes"]:
                    fn = node.args[1] if len(node.args) >= 2 else None
                    if fn is None and len(node.args) == 1:
                        fn = node.args[0]
                    for kw in node.keywords:
                        if kw.arg in ("action", "node") and not isinstance(kw.value, ast.Constant):
                            fn = kw.value
                    for target in self._functions_named(mod, fn):
                        nodes.add(target)
            for stmt in mod.tree.body:
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call)
                    and isinstance(stmt.value.func, ast.Attribute)
                    and stmt.value.func.attr in s["compile"]
                ):
                    compiled.add(f"{mod.name}.{stmt.targets[0].id}")

        for mod in self.repo.mods.values():
            local_graphs = {
                _dotted(n.targets[0])
                for n in ast.walk(mod.tree)
                if isinstance(n, ast.Assign)
                and len(n.targets) == 1
                and isinstance(n.value, ast.Call)
                and isinstance(n.value.func, ast.Attribute)
                and n.value.func.attr in s["compile"]
            }
            for func, cls in _functions(mod.tree):
                if (mod.rel, func.lineno) in nodes:
                    self._graph_node(mod, func, cls, store, s)
                for node in _body_nodes(func):
                    # the input dict handed to a compiled graph
                    if not (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr in s["invokes"]
                        and node.args
                        and isinstance(node.args[0], ast.Dict)
                    ):
                        continue
                    graph = node.func.value
                    qualified = self.repo.canonical(self.repo.qualify(mod, graph))
                    if _dotted(graph) in local_graphs or qualified in compiled:
                        self._dict_writes(mod, node.args[0], None, store)

    def _functions_named(self, mod: _Module, expr: ast.AST | None) -> list[tuple[str, int]]:
        """(file, def line) of the repo function an add_node argument names."""
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            if expr.value.id in ("self", "cls"):
                return [
                    (mod.rel, f.lineno)
                    for f, c in _functions(mod.tree)
                    if c is not None and f.name == expr.attr
                ]
        found = self.repo.definition(self.repo.qualify(mod, expr))
        if found and isinstance(found[1], _FUNCS):
            return [(found[0].rel, found[1].lineno)]
        return []

    def _graph_node(self, mod, func, cls, store, s) -> None:
        params = _positional(func, cls is not None)
        if not params:
            return
        state = params[0].arg
        scope = self.repo.qualify(mod, params[0].annotation) if params[0].annotation else None

        def is_state(node: ast.AST) -> bool:
            return isinstance(node, ast.Name) and node.id == state

        nodes = list(_body_nodes(func))
        calls = {id(n.func) for n in nodes if isinstance(n, ast.Call)}
        for node in nodes:
            if isinstance(node, ast.Subscript) and is_state(node.value):
                k = _literal(node.slice)
                key = Key("state", scope, frozenset({k}) if k is not None else None)
                if isinstance(node.ctx, ast.Load):
                    self.read(mod, node, key, store, "item", state)
            elif (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Subscript)
                and is_state(node.targets[0].value)
            ):
                k = _literal(node.targets[0].slice)
                key = Key("state", scope, frozenset({k}) if k is not None else None)
                self.write(mod, node.value, key, store, "item")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if is_state(node.func.value) and node.func.attr == "get" and node.args:
                    k = _literal(node.args[0])
                    key = Key("state", scope, frozenset({k}) if k is not None else None)
                    self.read(mod, node, key, store, "call", "get")
            elif isinstance(node, ast.Attribute) and is_state(node.value):
                if isinstance(node.ctx, ast.Load) and id(node) not in calls:
                    self.read(
                        mod,
                        node,
                        Key("state", scope, frozenset({node.attr})),
                        store,
                        "attr",
                        node.attr,
                    )
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict):
                self._dict_writes(mod, node.value, scope, store)
            if isinstance(node, ast.Call):
                callee = _dotted(node.func) or ""
                if callee.rsplit(".", 1)[-1] in s["updates"]:
                    for kw in node.keywords:
                        if kw.arg == "update" and isinstance(kw.value, ast.Dict):
                            self._dict_writes(mod, kw.value, scope, store)

    def _dict_writes(self, mod, d: ast.Dict, scope, store) -> None:
        for k, v in zip(d.keys, d.values, strict=True):
            if k is None:  # **spread
                continue
            name = _literal(k)
            self.write(
                mod, v, Key("state", scope, frozenset({name}) if name else None), store, "dict"
            )

    # -- queue ----------------------------------------------------------------

    def _queue(self, store: Store) -> None:
        task_res = [re.compile(r) for r in store.shapes["tasks"]]
        s = {role: set(names) for role, names in store.shapes.items()}
        tasks: dict[tuple[str, int], str] = {}  # (file, def line) -> task name
        for mod in self.repo.mods.values():
            for func, cls in _functions(mod.tree):
                for dec in func.decorator_list:
                    call = dec if isinstance(dec, ast.Call) else None
                    callee = _dotted(call.func if call else dec)
                    if not callee or not any(r.match(callee) for r in task_res):
                        continue
                    kws = {kw.arg: kw.value for kw in call.keywords} if call else {}
                    name = mod.string(kws.get("name")) or f"{mod.name}.{func.name}"
                    tasks[(mod.rel, func.lineno)] = name
                    bind = isinstance(kws.get("bind"), ast.Constant) and kws["bind"].value is True
                    params = _positional(func, bind or cls is not None)
                    for i, p in enumerate(params):
                        key = Key("queue", name, frozenset({f"#{i}", p.arg}))
                        self.read(mod, p, key, store, "param", p.arg)
                    for p in func.args.kwonlyargs:
                        key = Key("queue", name, frozenset({p.arg}))
                        self.read(mod, p, key, store, "param", p.arg)
        if not tasks:
            return
        for mod in self.repo.mods.values():
            for node in ast.walk(mod.tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                    continue
                method = node.func.attr
                if method in s["sends"]:
                    name = mod.string(node.args[0]) if node.args else None
                    self._task_call(mod, node, name, 1, store)
                elif method in s["enqueues"]:
                    found = self.repo.definition(self.repo.qualify(mod, node.func.value))
                    name = tasks.get((found[0].rel, found[1].lineno)) if found else None
                    if name is None:
                        continue
                    if method != "delay":  # apply_async(args, kwargs, ...)
                        self._task_call(mod, node, name, 0, store)
                        continue
                    for i, v in enumerate(node.args):
                        if isinstance(v, ast.Starred):
                            break  # positions after a *spread are not known
                        key = Key("queue", name, frozenset({f"#{i}"}))
                        self.write(mod, v, key, store, "arg", f"delay#{i}")
                    for kw in node.keywords:
                        if kw.arg:
                            key = Key("queue", name, frozenset({kw.arg}))
                            self.write(mod, kw.value, key, store, "kwarg", kw.arg)

    def _task_call(self, mod, call: ast.Call, name, first: int, store) -> None:
        """The args and kwargs of send_task(name, args, kwargs) or apply_async(args,
        kwargs), positional from `first` or by keyword."""
        method = call.func.attr
        given = {kw.arg: (kw.value, "kwarg", kw.arg) for kw in call.keywords}
        for i, arg in enumerate(call.args[first : first + 2]):
            given.setdefault(("args", "kwargs")[i], (arg, "arg", f"{method}#{first + i}"))
        if "args" in given:
            args, shape, site = given["args"]
            if isinstance(args, (ast.List, ast.Tuple)):
                for i, v in enumerate(args.elts):
                    if isinstance(v, ast.Starred):
                        break
                    self.write(mod, v, Key("queue", name, frozenset({f"#{i}"})), store, "list")
            else:
                self.write(mod, args, Key("queue", name, None), store, shape, site)
        if "kwargs" in given:
            kwargs, shape, site = given["kwargs"]
            if isinstance(kwargs, ast.Dict):
                for k, v in zip(kwargs.keys, kwargs.values, strict=True):
                    if k is not None:
                        key = _literal(k)
                        names = frozenset({key}) if key else None
                        self.write(mod, v, Key("queue", name, names), store, "dict")
            else:
                self.write(mod, kwargs, Key("queue", name, None), store, shape, site)

    # -- mcp_tool -------------------------------------------------------------

    def _mcp_tool(self, store: Store) -> None:
        server_res = [re.compile(r) for r in store.shapes["servers"]]
        s = {role: set(names) for role, names in store.shapes.items()}
        local: dict[str, set[str]] = {m.name: set() for m in self.repo.mods.values()}
        shared: set[str] = set()

        def is_build(mod: _Module, expr: ast.AST | None) -> bool:
            if not isinstance(expr, ast.Call):
                return False
            qual = self.repo.qualify(mod, expr.func)
            return bool(qual) and any(r.match(qual) for r in server_res)

        def is_server(mod: _Module, expr: ast.AST | None) -> bool:
            text = _dotted(expr)
            if text in local[mod.name]:
                return True
            qual = self.repo.canonical(self.repo.qualify(mod, expr))
            return bool(qual) and qual in shared

        for _ in range(2):
            for mod in self.repo.mods.values():
                for node in ast.walk(mod.tree):
                    if isinstance(node, ast.Assign) and len(node.targets) == 1:
                        target_node, value = node.targets[0], node.value
                    elif isinstance(node, ast.AnnAssign) and node.value is not None:
                        target_node, value = node.target, node.value
                    else:
                        continue
                    target = _dotted(target_node)
                    if target is None:
                        continue
                    if is_build(mod, value) or is_server(mod, value):
                        local[mod.name].add(target)
                        if node in mod.tree.body and "." not in target:
                            shared.add(f"{mod.name}.{target}")

        if not any(local.values()):
            return

        def is_context_param(p: ast.arg) -> bool:
            ann = p.annotation
            while isinstance(ann, ast.Subscript):
                head = (_dotted(ann.value) or "").rsplit(".", 1)[-1]
                if head in ("Annotated", "Optional", "Union") and isinstance(ann.slice, ast.Tuple):
                    ann = ann.slice.elts[0] if ann.slice.elts else ann.value
                elif head in ("Annotated", "Optional"):
                    ann = ann.slice
                else:
                    ann = ann.value
            dotted = _dotted(ann) or ""
            return dotted == "Context" or dotted.endswith(".Context")

        has_tools = False

        def add_tool(fmod: _Module, func: ast.AST, cls: ast.ClassDef | None, name: str) -> None:
            nonlocal has_tools
            has_tools = True
            idx = 0
            for p in _positional(func, cls is not None):
                if is_context_param(p):
                    continue
                key = Key("mcp_tool", name, frozenset({f"#{idx}", p.arg}))
                self.read(fmod, p, key, store, "param", p.arg)
                idx += 1
            for p in func.args.kwonlyargs:
                if is_context_param(p):
                    continue
                key = Key("mcp_tool", name, frozenset({p.arg}))
                self.read(fmod, p, key, store, "param", p.arg)

        for mod in self.repo.mods.values():
            for func, cls in _functions(mod.tree):
                for dec in func.decorator_list:
                    call = dec if isinstance(dec, ast.Call) else None
                    callee = call.func if call else dec
                    if not (
                        isinstance(callee, ast.Attribute)
                        and callee.attr in s["decorators"]
                        and is_server(mod, callee.value)
                    ):
                        continue
                    kws = {kw.arg: kw.value for kw in call.keywords} if call else {}
                    first_arg = mod.string(call.args[0]) if call and call.args else None
                    name = mod.string(kws.get("name")) or first_arg or func.name
                    add_tool(mod, func, cls, name)
            for node in ast.walk(mod.tree):
                if not (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in s["registers"]
                    and is_server(mod, node.func.value)
                ):
                    continue
                kws = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                fn_expr = kws.get("fn") or (node.args[0] if node.args else None)
                found = self.repo.definition(self.repo.qualify(mod, fn_expr))
                if not (found and isinstance(found[1], _FUNCS)):
                    continue
                fmod, fnode = found
                second_arg = mod.string(node.args[1]) if len(node.args) >= 2 else None
                name = mod.string(kws.get("name")) or second_arg or fnode.name
                add_tool(fmod, fnode, None, name)

        if not has_tools:
            return

        for mod in self.repo.mods.values():
            dec_ids = {id(d) for f, _ in _functions(mod.tree) for d in f.decorator_list}
            for node in ast.walk(mod.tree):
                if not (
                    isinstance(node, ast.Call)
                    and id(node) not in dec_ids
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in s["calls"]
                ):
                    continue
                kws = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                name_expr = kws.get("name") or (node.args[0] if node.args else None)
                if name_expr is None:
                    continue
                name = mod.string(name_expr)
                arg_info = None
                if "arguments" in kws:
                    arg_info = (kws["arguments"], "kwarg", "arguments")
                elif len(node.args) >= 2:
                    arg_info = (node.args[1], "arg", f"{node.func.attr}#1")
                if arg_info is None:
                    continue
                args_node, shape, site = arg_info
                if isinstance(args_node, ast.Dict):
                    for k, v in zip(args_node.keys, args_node.values, strict=True):
                        if k is not None:
                            key = mod.string(k)
                            names = frozenset({key}) if key else None
                            self.write(mod, v, Key("mcp_tool", name, names), store, "dict")
                        else:
                            self.write(mod, v, Key("mcp_tool", name, None), store, shape, site)
                else:
                    self.write(mod, args_node, Key("mcp_tool", name, None), store, shape, site)

    # -- cache ----------------------------------------------------------------

    def _cache(self, store: Store) -> None:
        build_res = [re.compile(r) for r in store.shapes["stores"]]
        import_res = [re.compile(r) for r in store.shapes["imports"]]
        s = {role: set(names) for role, names in store.shapes.items()}
        local: dict[str, dict[str, str | None]] = {m.name: {} for m in self.repo.mods.values()}
        shared: dict[str, str | None] = {}

        def matches_build(mod: _Module, expr: ast.AST | None) -> bool:
            qual = self.repo.qualify(mod, expr)
            if qual and any(r.match(qual) for r in build_res):
                return True
            if isinstance(expr, ast.Attribute) and expr.attr == "from_url":
                base_qual = self.repo.qualify(mod, expr.value)
                return bool(base_qual) and any(r.match(base_qual) for r in build_res)
            return False

        def is_build(mod: _Module, expr: ast.AST | None) -> bool:
            return isinstance(expr, ast.Call) and matches_build(mod, expr.func)

        def default_scope(mod: _Module, target: str) -> str:
            return store.id if store.id == "redis-cache" else f"{mod.name}.{target}"

        def receiver(
            mod: _Module,
            expr: ast.AST | None,
            env: dict[str, str | None] | None = None,
            shadow: frozenset[str] = frozenset(),
        ) -> tuple[bool, str | None]:
            text = _dotted(expr)
            if env and text in env:
                return True, env[text]
            if text in shadow:
                return False, None
            if text in local[mod.name]:
                return True, local[mod.name][text]
            qual = self.repo.canonical(self.repo.qualify(mod, expr))
            if qual in shared:
                return True, shared[qual]
            if qual and any(r.match(qual) for r in import_res):
                return True, qual
            if is_build(mod, expr):
                return True, store.id
            return False, None

        for _ in range(2):
            for mod in self.repo.mods.values():
                for node in ast.walk(mod.tree):
                    if isinstance(node, ast.Assign) and len(node.targets) == 1:
                        target_node, value = node.targets[0], node.value
                    elif isinstance(node, ast.AnnAssign) and node.value is not None:
                        target_node, value = node.target, node.value
                    else:
                        continue
                    target = _dotted(target_node)
                    # A bare name bound inside a function is that function's own
                    # (the env below), not every same-named variable in the module.
                    if target is None or ("." not in target and node not in mod.tree.body):
                        continue
                    if is_build(mod, value):
                        found, scope = True, default_scope(mod, target)
                    else:
                        found, scope = receiver(mod, value)
                    if not found:
                        continue
                    names = local[mod.name]
                    names[target] = scope if names.get(target, scope) == scope else None
                    if node in mod.tree.body and "." not in target:
                        shared[f"{mod.name}.{target}"] = names[target]

        for mod in self.repo.mods.values():
            for func, _ in _functions(mod.tree):
                env: dict[str, str | None] = {}
                for p in [*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs]:
                    if p.annotation and matches_build(mod, p.annotation):
                        env[p.arg] = store.id if store.id == "redis-cache" else None
                others: set[str] = set()  # local names bound to something else
                for node in _body_nodes(func):
                    if isinstance(node, ast.Assign) and len(node.targets) == 1:
                        target_node, value = node.targets[0], node.value
                    elif isinstance(node, ast.AnnAssign) and node.value is not None:
                        target_node, value = node.target, node.value
                    else:
                        continue
                    if not isinstance(target_node, ast.Name):
                        continue
                    name = target_node.id
                    if is_build(mod, value):
                        found, scope = True, default_scope(mod, name)
                    else:
                        found, scope = receiver(mod, value, env)
                    if found:
                        env[name] = scope if env.get(name, scope) == scope else None
                    else:
                        others.add(name)
                shadow = frozenset(others - env.keys())
                for node in _body_nodes(func):
                    if (
                        isinstance(node, ast.Assign)
                        and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Subscript)
                    ):
                        sub = node.targets[0]
                        known, scope = receiver(mod, sub.value, env, shadow)
                        if known:
                            k = mod.string(sub.slice)
                            key = Key("cache", scope, frozenset({k}) if k is not None else None)
                            self.write(mod, node.value, key, store, "item")
                    elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
                        known, scope = receiver(mod, node.value, env, shadow)
                        if known:
                            k = mod.string(node.slice)
                            key = Key("cache", scope, frozenset({k}) if k is not None else None)
                            self.read(mod, node, key, store, "item", _dotted(node.value) or "")
                    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                        method = node.func.attr
                        known, scope = receiver(mod, node.func.value, env, shadow)
                        if not known:
                            continue
                        kws = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                        if method in s["writes"]:
                            if method == "hset":
                                self._cache_hset(mod, node, kws, scope, store)
                                continue
                            k_expr = (
                                kws.get("key")
                                or kws.get("name")
                                or (node.args[0] if node.args else None)
                            )
                            k = mod.string(k_expr)
                            key = Key("cache", scope, frozenset({k}) if k is not None else None)
                            if "value" in kws:
                                self.write(mod, kws["value"], key, store, "kwarg", "value")
                            elif "default" in kws:
                                self.write(mod, kws["default"], key, store, "kwarg", "default")
                            elif len(node.args) >= 2:
                                self.write(mod, node.args[1], key, store, "arg", f"{method}#1")
                        elif method in s["timed_writes"]:
                            k_expr = kws.get("name") or (node.args[0] if node.args else None)
                            k = mod.string(k_expr)
                            key = Key("cache", scope, frozenset({k}) if k is not None else None)
                            if "value" in kws:
                                self.write(mod, kws["value"], key, store, "kwarg", "value")
                            elif len(node.args) >= 3:
                                self.write(mod, node.args[2], key, store, "arg", f"{method}#2")
                        elif method in s["reads"]:
                            if method == "hget":
                                h = mod.string(node.args[0] if node.args else kws.get("name"))
                                f = mod.string(
                                    node.args[1] if len(node.args) >= 2 else kws.get("key")
                                )
                                names = (
                                    frozenset({f"{h}:{f}"})
                                    if (h is not None and f is not None)
                                    else None
                                )
                                key = Key("cache", scope, names)
                            else:
                                k_expr = (
                                    kws.get("key")
                                    or kws.get("name")
                                    or (node.args[0] if node.args else None)
                                )
                                k = mod.string(k_expr)
                                key = Key("cache", scope, frozenset({k}) if k is not None else None)
                            self.read(mod, node, key, store, "call", method)

    def _cache_hset(self, mod: _Module, node: ast.Call, kws: dict, scope, store: Store) -> None:
        h = mod.string(node.args[0] if node.args else kws.get("name"))
        if len(node.args) >= 3:
            f = mod.string(node.args[1])
            names = frozenset({f"{h}:{f}"}) if (h is not None and f is not None) else None
            self.write(mod, node.args[2], Key("cache", scope, names), store, "arg", "hset#2")
        elif "mapping" in kws and isinstance(kws["mapping"], ast.Dict):
            d = kws["mapping"]
            for k, v in zip(d.keys, d.values, strict=True):
                if k is not None:
                    f = mod.string(k)
                    names = frozenset({f"{h}:{f}"}) if (h is not None and f is not None) else None
                    self.write(mod, v, Key("cache", scope, names), store, "dict")

    # -- dict_cache -----------------------------------------------------------

    @staticmethod
    def _single_assign(stmt: ast.AST) -> tuple[ast.AST, ast.expr] | None:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            return stmt.targets[0], stmt.value
        if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            return stmt.target, stmt.value
        return None

    def _dict_cache(self, store: Store) -> None:
        """Module-level dict bindings written in one function and read in another."""
        s = {role: set(names) for role, names in store.shapes.items()}
        local: dict[str, dict[str, str]] = {m.name: {} for m in self.repo.mods.values()}
        shared: dict[str, str] = {}

        def is_dict_init(value: ast.AST) -> bool:
            if isinstance(value, ast.Dict):
                return True
            return (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id == "dict"
            )

        for mod in self.repo.mods.values():
            for stmt in mod.tree.body:
                pair = self._single_assign(stmt)
                if pair and isinstance(pair[0], ast.Name) and is_dict_init(pair[1]):
                    scope = f"{mod.name}.{pair[0].id}"
                    local[mod.name][pair[0].id] = scope
                    shared[scope] = scope

        if not shared:
            return

        def shadowed_in(func: ast.AST) -> frozenset[str]:
            globals_: set[str] = set()
            bound: set[str] = {
                p.arg
                for p in [
                    *func.args.posonlyargs,
                    *func.args.args,
                    *func.args.kwonlyargs,
                    *(a for a in (func.args.vararg, func.args.kwarg) if a is not None),
                ]
            }
            for node in _walk_scope_nodes(func):
                if isinstance(node, ast.Global):
                    globals_.update(node.names)
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    bound.add(node.id)
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    bound |= {(a.asname or a.name).split(".")[0] for a in node.names}
            return frozenset(bound - globals_)

        def dict_scope(mod: _Module, expr: ast.AST, shadow: frozenset[str]) -> str | None:
            if isinstance(expr, ast.Name):
                if expr.id in shadow:
                    return None
                if expr.id in local[mod.name]:
                    return local[mod.name][expr.id]
            qual = self.repo.canonical(self.repo.qualify(mod, expr))
            return shared.get(qual) if qual else None

        written_scopes: set[str] = set()
        pending_writes: list[tuple] = []
        pending_reads: list[tuple] = []

        for mod in self.repo.mods.values():
            for func, _ in _functions(mod.tree):
                shadow = shadowed_in(func)
                for node in _walk_scope_nodes(func):
                    if (
                        isinstance(node, ast.AugAssign)
                        and isinstance(node.op, ast.BitOr)
                        and (scope := dict_scope(mod, node.target, shadow))
                    ):
                        written_scopes.add(scope)
                        pending_writes.append(
                            (mod, node.value, Key("dict_cache", scope, None), "arg", "update#0")
                        )
                    elif (
                        isinstance(node, ast.Assign)
                        and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Subscript)
                    ):
                        sub = node.targets[0]
                        if scope := dict_scope(mod, sub.value, shadow):
                            k = mod.string(sub.slice)
                            key = Key(
                                "dict_cache", scope, frozenset({k}) if k is not None else None
                            )
                            written_scopes.add(scope)
                            pending_writes.append((mod, node.value, key, "item", ""))
                    elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
                        if scope := dict_scope(mod, node.value, shadow):
                            k = mod.string(node.slice)
                            key = Key(
                                "dict_cache", scope, frozenset({k}) if k is not None else None
                            )
                            pending_reads.append(
                                (mod, node, key, "item", _dotted(node.value) or "")
                            )
                    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                        method = node.func.attr
                        scope = dict_scope(mod, node.func.value, shadow)
                        if not scope:
                            continue
                        kws = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                        if method == "setdefault" and method in s["writes"]:
                            k = mod.string(kws.get("key") or (node.args[0] if node.args else None))
                            key = Key(
                                "dict_cache", scope, frozenset({k}) if k is not None else None
                            )
                            val = kws.get("default") or (
                                node.args[1] if len(node.args) >= 2 else None
                            )
                            if val is not None:
                                written_scopes.add(scope)
                                pending_writes.append((mod, val, key, "arg", "setdefault#1"))
                        elif method == "update" and method in s["writes"]:
                            if node.args and isinstance(node.args[0], ast.Dict):
                                d = node.args[0]
                                for k_node, v_node in zip(d.keys, d.values, strict=True):
                                    if k_node is not None:
                                        k = mod.string(k_node)
                                        key = Key(
                                            "dict_cache",
                                            scope,
                                            frozenset({k}) if k is not None else None,
                                        )
                                        written_scopes.add(scope)
                                        pending_writes.append((mod, v_node, key, "dict", ""))
                                    else:
                                        written_scopes.add(scope)
                                        pending_writes.append(
                                            (
                                                mod,
                                                v_node,
                                                Key("dict_cache", scope, None),
                                                "arg",
                                                "update#0",
                                            )
                                        )
                            elif node.args:
                                written_scopes.add(scope)
                                pending_writes.append(
                                    (
                                        mod,
                                        node.args[0],
                                        Key("dict_cache", scope, None),
                                        "arg",
                                        "update#0",
                                    )
                                )
                            for kw in node.keywords:
                                written_scopes.add(scope)
                                if kw.arg:
                                    key = Key("dict_cache", scope, frozenset({kw.arg}))
                                    pending_writes.append((mod, kw.value, key, "kwarg", kw.arg))
                                else:
                                    pending_writes.append(
                                        (
                                            mod,
                                            kw.value,
                                            Key("dict_cache", scope, None),
                                            "arg",
                                            "update#0",
                                        )
                                    )
                        elif method in s["reads"]:
                            k = mod.string(kws.get("key") or (node.args[0] if node.args else None))
                            key = Key(
                                "dict_cache", scope, frozenset({k}) if k is not None else None
                            )
                            pending_reads.append((mod, node, key, "call", method))

        for mod, node, key, shape, name in pending_writes:
            self.write(mod, node, key, store, shape, name)
        for mod, node, key, shape, name in pending_reads:
            if key.scope in written_scopes:
                self.read(mod, node, key, store, shape, name)

    # -- file -----------------------------------------------------------------

    def _file(self, store: Store) -> None:
        """Files written to a path or directory and read back from a matching path."""
        s = {role: set(names) for role, names in store.shapes.items()}
        write_methods = s["writes"]
        read_methods = s["reads"]
        path_consts: dict[str, dict[str, str]] = {m.name: {} for m in self.repo.mods.values()}
        shared_paths: dict[str, str] = {}
        join_callees = frozenset({"os.path.join", "posixpath.join", "ntpath.join"})

        def unwrap_path(expr: ast.AST) -> ast.AST:
            while isinstance(expr, ast.Call):
                cname = _dotted(expr.func) or ""
                tail = cname.rsplit(".", 1)[-1]
                if tail == "resolve" and isinstance(expr.func, ast.Attribute) and not expr.args:
                    expr = expr.func.value
                elif (
                    tail in ("Path", "PurePath", "str")
                    and len(expr.args) == 1
                    and not expr.keywords
                ):
                    expr = expr.args[0]
                else:
                    break
            return expr

        def const_path_str(
            mod: _Module, expr: ast.AST, shadow: frozenset[str] = frozenset()
        ) -> str | None:
            inner = unwrap_path(expr)
            if (val := mod.string(inner)) is not None:
                return val
            if isinstance(inner, ast.Name):
                if inner.id in shadow:
                    return None
                if inner.id in path_consts[mod.name]:
                    return path_consts[mod.name][inner.id]
            qual = self.repo.canonical(self.repo.qualify(mod, inner))
            return shared_paths.get(qual) if qual else None

        for mod in self.repo.mods.values():
            for stmt in mod.tree.body:
                pair = self._single_assign(stmt)
                if pair and isinstance(pair[0], ast.Name):
                    val = mod.string(unwrap_path(pair[1]))
                    if val is not None:
                        path_consts[mod.name][pair[0].id] = val
                        shared_paths[f"{mod.name}.{pair[0].id}"] = val

        def path_key(
            mod: _Module,
            expr: ast.AST,
            local_keys: dict[str, Key],
            shadow: frozenset[str],
        ) -> Key | None:
            inner = unwrap_path(expr)
            if isinstance(inner, ast.Name) and inner.id in local_keys:
                return local_keys[inner.id]
            if (val := const_path_str(mod, inner, shadow)) is not None:
                return Key("file", f"file:{val.rstrip('/')}", frozenset({"*"}))
            base: ast.AST | None = None
            mids: list[ast.AST] = []
            child: ast.AST | None = None
            if isinstance(inner, ast.BinOp) and isinstance(inner.op, ast.Div):
                base, child = inner.left, inner.right
            elif isinstance(inner, ast.Call):
                qual_fn = self.repo.qualify(mod, inner.func) or _dotted(inner.func) or ""
                tail = qual_fn.rsplit(".", 1)[-1]
                if (qual_fn in join_callees or tail in ("Path", "PurePath")) and len(
                    inner.args
                ) >= 2:
                    base, mids, child = inner.args[0], list(inner.args[1:-1]), inner.args[-1]
            if base is None or child is None:
                return None
            base_val = const_path_str(mod, base, shadow)
            if base_val is not None:
                scope = f"dir:{base_val.rstrip('/')}"
            else:
                if isinstance(unwrap_path(base), ast.Name) and unwrap_path(base).id in shadow:
                    return None
                qual = self.repo.canonical(self.repo.qualify(mod, unwrap_path(base)))
                if not qual:
                    return None
                scope = f"dir:{qual}"
            for seg in mids:
                seg_val = const_path_str(mod, seg, shadow)
                if seg_val is None:
                    return Key("file", scope, None)
                scope = f"{scope}/{seg_val.strip('/')}"
            child_val = const_path_str(mod, child, shadow)
            names = frozenset({child_val}) if child_val is not None else None
            return Key("file", scope, names)

        def is_open_call(mod: _Module, node: ast.AST) -> tuple[ast.expr, bool, bool] | None:
            if not isinstance(node, ast.Call):
                return None
            cname = self.repo.qualify(mod, node.func) or _dotted(node.func) or ""
            if cname not in s["opens"]:
                return None
            kws = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            path_arg = kws.get("file") or (node.args[0] if node.args else None)
            if path_arg is None:
                return None
            mode_expr = kws.get("mode") or (node.args[1] if len(node.args) >= 2 else None)
            mode = mod.string(mode_expr) if mode_expr is not None else "r"
            if mode is None:
                return None
            is_write = any(ch in mode for ch in ("w", "a", "x", "+"))
            is_read = "r" in mode or "+" in mode
            return path_arg, is_write, is_read

        def shadowed_in(func: ast.AST) -> frozenset[str]:
            globals_: set[str] = set()
            bound: set[str] = {
                p.arg
                for p in [
                    *func.args.posonlyargs,
                    *func.args.args,
                    *func.args.kwonlyargs,
                    *(a for a in (func.args.vararg, func.args.kwarg) if a is not None),
                ]
            }
            for node in _walk_scope_nodes(func):
                if isinstance(node, ast.Global):
                    globals_.update(node.names)
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    bound.add(node.id)
            return frozenset(bound - globals_)

        written_scopes: set[str] = set()
        pending_writes: list[tuple] = []
        pending_reads: list[tuple] = []

        for mod in self.repo.mods.values():
            for func, _ in _functions(mod.tree):
                shadow = shadowed_in(func)
                local_keys: dict[str, Key] = {}
                writers: dict[str, Key] = {}
                readers: dict[str, Key] = {}
                for node in _walk_scope_nodes(func):
                    if isinstance(node, ast.withitem) and isinstance(node.optional_vars, ast.Name):
                        name = node.optional_vars.id
                        local_keys.pop(name, None)
                        writers.pop(name, None)
                        readers.pop(name, None)
                        if opened := is_open_call(mod, node.context_expr):
                            key = path_key(mod, opened[0], local_keys, shadow)
                            if key is not None:
                                if opened[1]:
                                    writers[name] = key
                                if opened[2]:
                                    readers[name] = key
                        continue
                    pair = self._single_assign(node)
                    if pair and isinstance(pair[0], ast.Name):
                        name, value = pair[0].id, pair[1]
                        local_keys.pop(name, None)
                        writers.pop(name, None)
                        readers.pop(name, None)
                        if opened := is_open_call(mod, value):
                            key = path_key(mod, opened[0], local_keys, shadow)
                            if key is not None:
                                if opened[1]:
                                    writers[name] = key
                                if opened[2]:
                                    readers[name] = key
                        elif (key := path_key(mod, value, local_keys, shadow)) is not None:
                            local_keys[name] = key
                        continue
                    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                        continue
                    attr = node.func.attr
                    recv = node.func.value
                    kws = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                    if (
                        isinstance(recv, ast.Name)
                        and recv.id in writers
                        and attr in write_methods
                        and attr not in ("write_text", "write_bytes")
                        and node.args
                    ):
                        key = writers[recv.id]
                        written_scopes.add(key.scope)
                        pending_writes.append((mod, node.args[0], key, "arg", f"{attr}#0"))
                    elif (
                        isinstance(recv, ast.Name)
                        and recv.id in readers
                        and attr in read_methods
                        and attr not in ("read_text", "read_bytes")
                    ):
                        pending_reads.append((mod, node, readers[recv.id], "call", attr))
                    elif attr in ("write_text", "write_bytes") and attr in write_methods:
                        key = path_key(mod, recv, local_keys, shadow)
                        val = kws.get("data") or (node.args[0] if node.args else None)
                        if key is not None and val is not None:
                            written_scopes.add(key.scope)
                            pending_writes.append((mod, val, key, "arg", f"{attr}#0"))
                    elif attr in ("read_text", "read_bytes") and attr in read_methods:
                        key = path_key(mod, recv, local_keys, shadow)
                        if key is not None:
                            pending_reads.append((mod, node, key, "call", attr))
                    elif attr == "dump":
                        qual = self.repo.qualify(mod, node.func) or ""
                        fp_arg = kws.get("fp") or (node.args[1] if len(node.args) >= 2 else None)
                        obj_arg = kws.get("obj") or (node.args[0] if node.args else None)
                        if (
                            qual in ("pickle.dump", "json.dump")
                            and isinstance(fp_arg, ast.Name)
                            and obj_arg is not None
                            and fp_arg.id in writers
                        ):
                            key = writers[fp_arg.id]
                            written_scopes.add(key.scope)
                            pending_writes.append((mod, obj_arg, key, "arg", "dump#0"))
                    elif attr == "load":
                        qual = self.repo.qualify(mod, node.func) or ""
                        fp_arg = kws.get("fp") or (node.args[0] if node.args else None)
                        if (
                            qual in ("pickle.load", "json.load")
                            and isinstance(fp_arg, ast.Name)
                            and fp_arg.id in readers
                        ):
                            pending_reads.append((mod, node, readers[fp_arg.id], "call", "load"))

        for mod, node, key, shape, name in pending_writes:
            self.write(mod, node, key, store, shape, name)
        for mod, node, key, shape, name in pending_reads:
            if key.scope in written_scopes:
                self.read(mod, node, key, store, shape, name)

    # -- sql ------------------------------------------------------------------

    def _sql(self, store: Store) -> None:
        """INSERT and UPDATE statements write columns; a SELECT's rows read them back.
        Writes first, so a `SELECT *` row read whole names the columns written."""
        executes = set(store.shapes["executes"])

        def statement(mod: _Module, node: ast.AST, local: dict[str, str]) -> str | None:
            """The SQL an execute call runs: a literal, a module constant, or a name the
            function binds once to a literal (`local`)."""
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in executes
                and node.args
            ):
                sql = node.args[0]
                if isinstance(sql, ast.Name) and sql.id in local:
                    return local[sql.id]
                return mod.string(sql)
            return None

        written: dict[str, set[str]] = {}
        for mod in self.repo.mods.values():
            local_of: dict[ast.AST, dict[str, str]] = {}
            for func, _ in _functions(mod.tree):
                local = _local_strings(func)
                for node in _body_nodes(func):
                    local_of[node] = local
            for node in ast.walk(mod.tree):
                sql = statement(mod, node, local_of.get(node, {}))
                parsed = _sql_write(sql) if sql else None
                if parsed is None or len(node.args) < 2:
                    continue
                table, columns = parsed  # placeholder (position or name) -> column
                written.setdefault(table, set()).update(columns.values())
                params = node.args[1]
                if isinstance(params, (ast.Tuple, ast.List)):
                    for i, value in enumerate(params.elts):
                        if isinstance(value, ast.Starred):
                            break
                        if i in columns:
                            key = Key("sql", table, frozenset({columns[i]}))
                            self.write(mod, value, key, store, "list")
                elif isinstance(params, ast.Dict):
                    for k, value in zip(params.keys, params.values, strict=True):
                        name = mod.string(k)
                        if name in columns:
                            key = Key("sql", table, frozenset({columns[name]}))
                            self.write(mod, value, key, store, "dict")

        for mod in self.repo.mods.values():
            for func, _ in _functions(mod.tree):
                _SqlFunction(self, mod, func, store, statement, written).run()

    # -- http_route -----------------------------------------------------------

    def _http_route(self, store: Store) -> None:
        """The body fields a Python requests or httpx call sends, and the request fields
        a FastAPI or Flask route handler reads. A TypeScript or JavaScript client's
        writes come from its tables (ts_writes)."""
        from rowan2 import authz  # here: authz imports rowan2.opengrep, which imports this

        self._http_writes(store)
        sent = any(w.key.kind == "http_route" for w in [*self.writes, *(self.foreign or [])])
        if self.foreign is not None and not sent:
            return  # no client sends a request: the route table parses every file
        inputs = set(store.shapes["requests"])
        funcs = {}
        for mod in self.repo.mods.values():
            for func, cls in _functions(mod.tree):
                funcs[(mod.rel, func.lineno)] = (mod, func, cls)

        def request_input(mod: _Module, expr: ast.AST) -> str | None:
            """The text of `request.json` or `request.get_json()`, flask's request."""
            call = isinstance(expr, ast.Call) and not expr.args and not expr.keywords
            attr = expr.func if call else expr
            if not (isinstance(attr, ast.Attribute) and attr.attr in inputs):
                return None
            if self.repo.qualify(mod, attr.value) != "flask.request":
                return None
            return f"{_dotted(attr)}()" if call else _dotted(attr)

        trees = {mod.rel: mod.tree for mod in self.repo.mods.values()}
        for rel, line, kind, methods, path in authz.py_routes(self.repo.root, trees):
            if (rel, line) not in funcs:
                continue
            mod, func, cls = funcs[(rel, line)]
            scopes = [route_scope(m, path) for m in methods.split("/") if m != "ANY"]
            for scope in scopes:
                if kind == "fastapi":
                    for p, default in authz._py_params(func):
                        head = (_dotted(p.annotation) or "").rsplit(".", 1)[-1]
                        depends = isinstance(default, ast.Call) and authz._py_name(
                            default.func
                        ) in ("Depends", "Security")
                        if (cls and p.arg in ("self", "cls")) or head in authz.NOT_INPUT or depends:
                            continue
                        names = frozenset({p.arg, *self._model_fields(mod, p.annotation)})
                        self.read(mod, p, Key("http_route", scope, names), store, "param", p.arg)
                    continue
                for node in _body_nodes(func):
                    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
                        target, field_expr, shape = node.value, node.slice, "item"
                    elif (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "get"
                        and node.args
                    ):
                        target, field_expr, shape = node.func.value, node.args[0], "call"
                    else:
                        continue
                    text, name = request_input(mod, target), mod.string(field_expr)
                    if text and name:
                        key = Key("http_route", scope, frozenset({name}))
                        self.read(mod, node, key, store, shape, text if shape == "item" else "get")

    def _http_writes(self, store: Store) -> None:
        modules, clients = set(store.shapes["modules"]), set(store.shapes["clients"])
        methods, bodies = set(store.shapes["methods"]), store.shapes["bodies"]

        def bound(mod: _Module, nodes: list[ast.AST]) -> set[str]:
            """The names and attributes these nodes bind to a client: `s = Session()`,
            `self.client: httpx.Client = httpx.Client()`, `with httpx.Client() as c`."""
            out = set()
            for node in nodes:
                if isinstance(node, ast.Assign) and len(node.targets) == 1:
                    target, value = node.targets[0], node.value
                elif isinstance(node, ast.AnnAssign):
                    target, value = node.target, node.value
                elif isinstance(node, ast.withitem):
                    target, value = node.optional_vars, node.context_expr
                else:
                    continue
                name = _dotted(target)
                if name and isinstance(value, ast.Call):
                    if self.repo.qualify(mod, value.func) in clients:
                        out.add(name)
            return out

        for mod in self.repo.mods.values():
            # A bare name is bound in its own function; a module global or an attribute
            # (`self.session`) is seen from every function in the module.
            scopes = [mod.tree, *(func for func, _ in _functions(mod.tree))]
            nodes = {id(scope): list(_body_nodes(scope)) for scope in scopes}
            local = {id(scope): bound(mod, nodes[id(scope)]) for scope in scopes}
            shared = local[id(mod.tree)] | {
                n for names in local.values() for n in names if "." in n
            }
            for scope in scopes:
                clients_here = shared | local[id(scope)]
                for node in nodes[id(scope)]:
                    if not (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr in methods
                        and node.args
                    ):
                        continue
                    recv = node.func.value
                    if not (
                        self.repo.qualify(mod, recv) in modules or _dotted(recv) in clients_here
                    ):
                        continue
                    path = _url(mod, node.args[0])
                    if path is None:
                        continue
                    scope_key = route_scope(node.func.attr, path)
                    kws = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                    for arg in bodies:
                        body = kws.get(arg)
                        if isinstance(body, ast.Dict):
                            for k, v in zip(body.keys, body.values, strict=True):
                                name = mod.string(k) if k is not None else None
                                if name:  # a ** spread or computed key is left out
                                    key = Key("http_route", scope_key, frozenset({name}))
                                    self.write(mod, v, key, store, "dict")
                        elif body is not None:
                            key = Key("http_route", scope_key, None)
                            self.write(mod, body, key, store, "kwarg", arg)

    def _model_fields(self, mod: _Module, ann: ast.AST | None) -> set[str]:
        """The annotated fields of the repo class a parameter is annotated with: a
        FastAPI body model's fields are the JSON body's."""
        found = self.repo.definition(self.repo.qualify(mod, ann))
        if not (found and isinstance(found[1], ast.ClassDef)):
            return set()
        return {
            s.target.id
            for s in found[1].body
            if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)
        }


def _url(mod: _Module, node: ast.AST) -> str | None:
    """A request URL's text, a part not known here as {} (route_scope drops a leading
    one as the base URL), or None when no part of it is known."""
    if isinstance(node, ast.JoinedStr):
        parts = [
            v.value if isinstance(v, ast.Constant) else mod.string(v.value) or "{}"
            for v in node.values
        ]
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts = [_url(mod, node.left) or "{}", _url(mod, node.right) or "{}"]
    else:
        return mod.string(node)
    text = "".join(parts)
    return text if text.replace("{}", "") else None


def route_scope(method: str, path: str) -> str:
    """An http_route key's scope, "POST /api/run": the path without a URL's origin (or a
    template's leading base URL), its query or a trailing slash, and each path parameter
    ({id}, :id, <int:id>, a template's substitution) as {*}."""
    path = re.sub(r"^([a-z][a-z0-9+.-]*://[^/]*|\{\})", "", path).split("?")[0].split("#")[0]
    parts = ["{*}" if re.fullmatch(r"\{.*\}|:\w+|<[^>]*>", p) else p for p in path.split("/") if p]
    return f"{method.upper()} /{'/'.join(parts)}"


def ts_writes(tables: dict[str, dict], specs: list[Store]) -> list[Access]:
    """The store writes rowan2/ts/extract.js found in TypeScript and JavaScript files,
    each under the first store spec of its kind; a kind with no spec is left out."""
    by_kind = {}
    for s in specs:
        by_kind.setdefault(s.kind, s.id)
    out = []
    for rel, table in tables.items():
        for start, end, line, kind, scope, names, shape, name in table.get("stores", []):
            if kind not in by_kind:
                continue
            if kind == "http_route":
                method, _, path = scope.partition(" ")
                scope = route_scope(method, path)
            key = Key(kind, scope, None if names is None else frozenset(names))
            out.append(Access(rel, start, end, line, key, by_kind[kind], shape, name))
    return sorted(out)


# SQL text is read for its table and columns only, and only when it is a string literal
# or a module constant: a statement built at run time has no key. Identifiers are
# compared lowercased, as unquoted SQL names are.
_SQL_INSERT = re.compile(
    r"\s*(?:INSERT|REPLACE)\s+(?:OR\s+\w+\s+)?INTO\s+([\w.\"`\[\]]+)\s*\(", re.I
)
_SQL_UPDATE = re.compile(r"\s*UPDATE\s+(?:OR\s+\w+\s+)?([\w.\"`\[\]]+)\s+SET\s", re.I)
_SQL_SELECT = re.compile(r"\s*SELECT\s", re.I)
_SQL_FROM = re.compile(r"\bFROM\s+([\w.\"`\[\]]+)(\s*,)?", re.I)
_SQL_END_OF_SET = re.compile(r"\s(?:WHERE|RETURNING|FROM)\s", re.I)
# A placeholder: positional (?, %s) or named (:name, %(name)s)
_SQL_PARAM = re.compile(r"\?|%s|(?<![:\w]):(\w+)|%\((\w+)\)s")
_SQL_QUOTED = re.compile(r"'(?:[^']|'')*'")  # a quoted literal, whose `?` is not a placeholder


def _local_strings(func: ast.AST) -> dict[str, str]:
    """The names a function binds exactly once, to a string literal: `sql = "..."`."""
    seen: dict[str, int] = {}
    out: dict[str, str] = {}
    for node in _body_nodes(func):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            seen[node.id] = seen.get(node.id, 0) + 1
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and (text := _literal(node.value)) is not None
        ):
            out[node.targets[0].id] = text
    return {name: text for name, text in out.items() if seen.get(name) == 1}


def _sql_name(text: str) -> str:
    """`"Jobs"`, `main.jobs` or `[jobs]` -> `jobs`."""
    return text.strip().split(".")[-1].strip('"`[]').lower()


def _sql_split(text: str) -> list[str]:
    """Split at the commas outside parentheses."""
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return parts


def _sql_depth(text: str, end: int) -> int:
    """How many parentheses are open at index end."""
    return text.count("(", 0, end) - text.count(")", 0, end)


def _sql_group(text: str, open_at: int) -> int | None:
    """The index of the parenthesis closing the one at open_at."""
    depth = 0
    for i in range(open_at, len(text)):
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        if depth == 0:
            return i
    return None


def _sql_write(sql: str) -> tuple[str, dict[int | str, str]] | None:
    """(table, placeholder -> column) for an INSERT ... VALUES or an UPDATE ... SET.
    A placeholder is its position among the positional ones, or its name."""
    pairs: list[tuple[str, str]] = []  # (column, its value's SQL)
    if m := _SQL_INSERT.match(sql):
        end = _sql_group(sql, m.end() - 1)
        values = re.match(r"\s*VALUES\s*\(", sql[end + 1 :], re.I) if end else None
        if end is None or values is None:  # INSERT ... SELECT copies, writes no parameter
            return None
        vstart = end + 1 + values.end() - 1
        vend = _sql_group(sql, vstart)
        if vend is None:
            return None
        columns = _sql_split(sql[m.end() : end])
        pairs = list(zip(columns, _sql_split(sql[vstart + 1 : vend]), strict=False))
    elif m := _SQL_UPDATE.match(sql):
        rest = sql[m.end() :]
        stop = _SQL_END_OF_SET.search(rest)
        for assignment in _sql_split(rest[: stop.start()] if stop else rest):
            column, eq, value = assignment.partition("=")
            if eq:
                pairs.append((column, value))
    else:
        return None
    out: dict[int | str, str] = {}
    position = 0
    for column, value in pairs:
        for p in _SQL_PARAM.finditer(_SQL_QUOTED.sub("''", value)):
            name = p.group(1) or p.group(2)
            if name is None:
                out[position] = _sql_name(column)
                position += 1
            else:
                out[name] = _sql_name(column)
    return (_sql_name(m.group(1)), out) if out else None


def _sql_select(sql: str) -> tuple[str | None, list[str | None] | None] | None:
    """(table, each selected column's name or None) for a SELECT; the columns are None
    for `*`, the table None for a join, whose columns may come from another table."""
    if not _SQL_SELECT.match(sql):
        return None
    # the statement's own FROM, not one inside a subquery or EXTRACT(... FROM ...)
    m = next((f for f in _SQL_FROM.finditer(sql) if _sql_depth(sql, f.start()) == 0), None)
    if m is None:
        return None
    scope = None if m.group(2) or re.search(r"\bJOIN\b", sql, re.I) else _sql_name(m.group(1))
    columns: list[str | None] = []
    for item in _sql_split(sql[_SQL_SELECT.match(sql).end() : m.start()]):
        item = item.strip()
        if item == "*" or item.endswith(".*"):
            return scope, None
        alias = re.search(r"\s(?:AS\s+)?([\w\"`]+)$", item, re.I)
        if alias:
            columns.append(_sql_name(alias.group(1)))
        elif re.fullmatch(r"[\w.\"`\[\]]+", item):
            columns.append(_sql_name(item))
        else:
            columns.append(None)
    return scope, columns


class _SqlFunction:
    """The cursors and rows of SELECT statements inside one function, and the reads of
    their columns: `row["col"]`, `row[0]`, or the row whole (`dict(row)`,
    `Model(**row)`, `return row`), from fetchone, fetchall or the cursor itself."""

    def __init__(self, ix: _Indexer, mod: _Module, func, store: Store, statement, written):
        self.ix, self.mod, self.func, self.store = ix, mod, func, store
        self.statement, self.written = statement, written
        self.local = _local_strings(func)
        self.one_methods = set(store.shapes["fetch_one"])
        self.many_methods = set(store.shapes["fetch_many"])
        # name -> the SELECT it holds the cursor, rows or one row of (None: several)
        self.cursors: dict[str, tuple | None] = {}
        self.lists: dict[str, tuple | None] = {}
        self.rows: dict[str, tuple | None] = {}

    def select(self, node: ast.AST) -> tuple | None:
        if isinstance(node, ast.Name):
            return self.cursors.get(node.id)
        sql = self.statement(self.mod, node, self.local)
        return _sql_select(sql) if sql else None

    def fetched(self, node: ast.AST, methods: set[str]) -> tuple | None:
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in methods
        ):
            return self.select(node.func.value)
        return None

    def many(self, node: ast.AST) -> tuple | None:
        """The SELECT whose rows iterating node yields."""
        if isinstance(node, ast.Name) and node.id in self.lists:
            return self.lists[node.id]
        return self.fetched(node, self.many_methods) or self.select(node)

    @staticmethod
    def bind(names: dict[str, tuple | None], name: str, sel: tuple) -> None:
        names[name] = sel if names.get(name, sel) == sel else None

    def run(self) -> None:
        nodes = list(_body_nodes(self.func))
        parents = {c: n for n in [self.func, *nodes] for c in ast.iter_child_nodes(n)}
        other: set[str] = set()  # names also bound to something that is not a row
        for _ in range(3):  # a cursor bound before the line fetching from it, in any order
            other = set()
            for node in nodes:
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    if len(targets) != 1 or not isinstance(targets[0], ast.Name):
                        continue
                    name, value = targets[0].id, node.value
                    if sel := self.fetched(value, self.one_methods):
                        self.bind(self.rows, name, sel)
                    elif sel := self.fetched(value, self.many_methods):
                        self.bind(self.lists, name, sel)
                    elif sel := self.select(value):
                        self.bind(self.cursors, name, sel)
                    else:
                        other.add(name)
                elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                    # `cur.execute("SELECT ...")` on a cursor, as psycopg and pymysql run it
                    receiver = getattr(node.value.func, "value", None)
                    if isinstance(receiver, ast.Name) and (sel := self.select(node.value)):
                        self.bind(self.cursors, receiver.id, sel)
                elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                    if isinstance(node.target, ast.Name) and (sel := self.many(node.iter)):
                        self.bind(self.rows, node.target.id, sel)
        # `row = clean(row)`: the name no longer holds only what the SELECT returned
        for name in other:
            for names in (self.rows, self.lists):
                if name in names:
                    names[name] = None
        for node in nodes:
            if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
                var = node.value.id if isinstance(node.value, ast.Name) else None
                sel = self.rows.get(var) if var else None
                if sel is None:
                    continue
                scope, columns = sel
                column = self.mod.string(node.slice)
                if column is None and isinstance(node.slice, ast.Constant) and columns:
                    i = node.slice.value
                    column = columns[i] if isinstance(i, int) and 0 <= i < len(columns) else None
                if column is not None:
                    key = Key("sql", scope, frozenset({column.lower()}))
                    self.ix.read(self.mod, node, key, self.store, "item", var)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                sel = self.rows.get(node.id)
                parent = parents.get(node)
                whole = (isinstance(parent, ast.Call) and node in parent.args) or isinstance(
                    parent, (ast.keyword, ast.Starred, ast.Return, ast.Yield)
                )
                if sel is None or not whole:
                    continue
                scope, columns = sel
                if columns is None:
                    names = self.written.get(scope) if scope else None
                else:
                    names = {c for c in columns if c} or None
                key = Key("sql", scope, frozenset(names) if names else None)
                self.ix.read(self.mod, node, key, self.store, "name", node.id)


# Builtins that hand back the items of their first argument, in some order.
_SAME_ITEMS = frozenset({"reversed", "sorted", "list", "tuple", "iter"})


class _OrmFunction:
    """Model instances, field reads and field writes inside one function."""

    def __init__(
        self,
        ix: _Indexer,
        mod: _Module,
        func,
        store: Store,
        models,
        bare,
        tables: dict[str, str] | None = None,
    ):
        self.ix, self.mod, self.func, self.store = ix, mod, func, store
        self.models, self.bare = models, bare
        self.tables = tables or {}
        self.managers = set(store.shapes["managers"])
        self.queries = set(store.shapes["queries"])
        self.writes = set(store.shapes["writes"])
        self.env: dict[str, str] = {}  # local name -> model

    def model_class(self, expr: ast.AST | None) -> str | None:
        """The model a Name or Attribute names as a class: its qualified name, or
        "?Name" when only a bare name that some model has is known."""
        qn = self.ix.repo.qualify(self.mod, expr)
        if qn is not None:
            return self.ix._class_name(qn, self.models)
        if isinstance(expr, ast.Name) and expr.id in self.bare and expr.id not in self.env:
            return f"?{expr.id}"  # a star import, say: the class is known by name only
        return None

    def annotated(self, ann: ast.AST | None) -> str | None:
        """The model a parameter annotation names: M, Optional[M], M | None, "M"."""
        if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
            from rowan2 import opengrep  # here: see _parse

            parsed = opengrep.parse_python(ann.value, mode="eval")
            if parsed is None:
                return None
            ann = parsed.body
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            return self.annotated(ann.left) or self.annotated(ann.right)
        if isinstance(ann, ast.Subscript) and (_dotted(ann.value) or "").endswith("Optional"):
            return self.annotated(ann.slice)
        return self.model_class(ann)

    def selected(self, expr: ast.AST) -> str | None:
        """The model of a query argument: Model itself, or select(Model)... chained."""
        while isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Attribute) and (_dotted(expr.func) or "").rsplit(".", 1)[
                -1
            ] not in ("select", "insert", "update"):
                expr = expr.func.value
                continue
            name = (_dotted(expr.func) or "").rsplit(".", 1)[-1]
            if name in ("select", "insert", "update") and expr.args:
                return self.model_class(expr.args[0])
            return None
        return self.model_class(expr)

    def instance(self, expr: ast.AST) -> str | None:
        """The model whose instances (or a queryset or list of them) expr yields."""
        if isinstance(expr, ast.Await):
            return self.instance(expr.value)
        if isinstance(expr, ast.Name):
            return self.env.get(expr.id)
        if isinstance(expr, ast.Subscript):
            return self.instance(expr.value)
        if isinstance(expr, ast.Attribute):
            if expr.attr in self.managers:
                return self.model_class(expr.value)
            return None
        if isinstance(expr, ast.Call):
            ctor = self.model_class(expr.func)
            if ctor is not None:
                return ctor
            f = expr.func
            # reversed(rows), sorted(rows), list(qs): the same instances, reordered
            if isinstance(f, ast.Name) and f.id in _SAME_ITEMS and expr.args:
                return self.instance(expr.args[0])
            if not isinstance(f, ast.Attribute):
                return None
            if f.attr in self.queries and expr.args:
                found = self.selected(expr.args[0])
                if found is not None:
                    return found
            # Model.read(...), Model.objects.filter(...).first(), qs.all()
            return self.model_class(f.value) or self.instance(f.value)
        return None

    def run(self) -> None:
        for p in [*self.func.args.posonlyargs, *self.func.args.args, *self.func.args.kwonlyargs]:
            m = self.annotated(p.annotation) if p.annotation else None
            if m:
                self.env[p.arg] = m
        nodes = list(_body_nodes(self.func))
        for _ in range(2):  # a loop may bind a name before the statement that uses it
            for node in nodes:
                if isinstance(node, ast.Assign) and len(node.targets) == 1:
                    target, m = node.targets[0], self.instance(node.value)
                elif isinstance(node, ast.AnnAssign):
                    target = node.target
                    m = self.annotated(node.annotation) or (
                        self.instance(node.value) if node.value else None
                    )
                elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                    target, m = node.target, self.instance(node.iter)
                elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                    target, m = node.optional_vars, self.instance(node.context_expr)
                else:
                    continue
                if isinstance(target, ast.Name) and m:
                    self.env[target.id] = m
        calls = {id(n.func) for n in nodes if isinstance(n, ast.Call)}
        for node in nodes:
            if isinstance(node, ast.Attribute) and id(node) not in calls:
                m = self.instance(node.value)
                if m and node.attr in self.fields(m):
                    if isinstance(node.ctx, ast.Load):
                        self.ix.read(
                            self.mod, node, self.key(m, node.attr), self.store, "attr", node.attr
                        )
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                t = node.targets[0]
                if isinstance(t, ast.Attribute):
                    m = self.instance(t.value)
                    if m and t.attr in self.fields(m):
                        self.ix.write(
                            self.mod, node.value, self.key(m, t.attr), self.store, "attr", t.attr
                        )
            elif isinstance(node, ast.Call):
                m = self.model_class(node.func)
                if m is None and isinstance(node.func, ast.Attribute):
                    if node.func.attr in self.writes:
                        m = self.selected(node.func.value) or self.instance(node.func.value)
                if m is None:
                    continue
                for kw in node.keywords:
                    if kw.arg and kw.arg in self.fields(m):
                        self.ix.write(
                            self.mod, kw.value, self.key(m, kw.arg), self.store, "kwarg", kw.arg
                        )

    def fields(self, model: str) -> set[str]:
        if model.startswith("?"):
            return set().union(*(self.models[q] for q in self.bare.get(model[1:], [])))
        return self.models.get(model, set())

    def key(self, model: str, name: str) -> Key:
        if model.startswith("?"):
            candidates = {self.tables.get(q) for q in self.bare.get(model[1:], [])}
            table = next(iter(candidates)) if len(candidates) == 1 else None
        else:
            table = self.tables.get(model)
        return Key("orm", model, frozenset({name}), table=table)


def index(
    root: Path, files: list[str], stores: list[Store], foreign: list[Access] | None = None
) -> tuple[list[Access], list[Access]]:
    """(writes, reads) of every store in these files, each sorted. Given `foreign`, the
    writes found in other languages' files, a route's reads are looked for only when
    some write sends a request."""
    ix = _Indexer(_Repo(Path(root), files), stores, foreign)
    ix.run()
    return sorted(set(ix.writes)), sorted(set(ix.reads))


# ---------------------------------------------------------------------------
# Opengrep patterns for the sites
# ---------------------------------------------------------------------------


# Opengrep rejects a regex much past 60 KB, so a long name list is split into chunks
# of this many names, one pattern each (as rowan2.crossfile.CHUNK).
CHUNK = 300


def _names_regexes(names) -> list[str]:
    ordered = sorted(re.escape(n) for n in names)
    return ["^(" + "|".join(ordered[i : i + CHUNK]) + ")$" for i in range(0, len(ordered), CHUNK)]


def sink_patterns(writes: list[Access]) -> list[dict]:
    """Opengrep sinks covering the values these writes store. They match more than
    the writes; a hit counts only where its span meets a write's (crossfile)."""
    by_shape: dict[str, set[str]] = {}
    for w in writes:
        by_shape.setdefault(w.shape, set()).add(w.name.split("#")[0])
    out = []

    def add(patterns: list[str], var: str | None = None, names=None) -> None:
        for regex in _names_regexes(names) if var else [None]:
            parts = [{"pattern-either": [{"pattern": p} for p in patterns]}]
            if regex:
                parts.append({"metavariable-regex": {"metavariable": var, "regex": regex}})
            out.append({"patterns": [*parts, {"focus-metavariable": "$V"}]})

    if "kwarg" in by_shape:
        add(["$F(..., $K=$V, ...)"], "$K", by_shape["kwarg"])
    if "arg" in by_shape:
        add(["$O.$M(..., $V, ...)"], "$M", by_shape["arg"])
    if "attr" in by_shape:
        add(["$R.$K = $V"], "$K", by_shape["attr"])
    if "item" in by_shape:
        add(["$R[$K] = $V"])
    if "dict" in by_shape:
        add(["{..., $K: $V, ...}"])
    if "prop" in by_shape:  # a TypeScript object literal's field, `{ cmd }` included
        add(["{..., $K: $V, ...}"], "$K", by_shape["prop"])
    if "list" in by_shape:
        add(["[..., $V, ...]", "(..., $V, ...)"])
    return out


def source_patterns(reads: list[Access]) -> list[dict]:
    """Opengrep sources covering these reads; as with sinks, matched back by span.
    Parameters need none: every parameter is already a source in the walk."""
    by_shape: dict[str, set[str]] = {}
    for r in reads:
        by_shape.setdefault(r.shape, set()).add(r.name)
    out = []
    for shape, pattern, var in (
        ("attr", "$O.$N", "$N"),
        ("call", "$O.$N(...)", "$N"),
        ("item", "$O[$N]", "$O"),
    ):
        for regex in _names_regexes(by_shape.get(shape, ())):
            regex_part = {"metavariable-regex": {"metavariable": var, "regex": regex}}
            out.append({"patterns": [{"pattern": pattern}, regex_part]})
    # a name handed on whole (sql's `Model(**row)`): only where it is handed on, not
    # every mention of it
    whole = [
        "$F(..., $N, ...)",
        "$F(..., $K=$N, ...)",
        "$F(..., *$N, ...)",
        "$F(..., **$N, ...)",
        "return $N",
        "yield $N",
    ]
    for regex in _names_regexes(by_shape.get("name", ())):
        out.append(
            {
                "patterns": [
                    {"pattern-either": [{"pattern": p} for p in whole]},
                    {"metavariable-regex": {"metavariable": "$N", "regex": regex}},
                    {"focus-metavariable": "$N"},
                ]
            }
        )
    return out
