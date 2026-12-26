"""Python call resolution: Pyright's language server first, repo-local name matching second.

resolve_calls() asks basedpyright-langserver where every call inside a function or method
goes. Pyright knows types, so `make().run()` or `self.holder.runner.run()` lands on the
right method. Two answers need fixing up: a constructor call lands on the class (mapped to
its `__init__`), and `fn = run_it; fn()` lands on the assignment (followed with another
lookup).

When Pyright has no answer, the usual cause is `try: from .x import A` / `except
ImportError: from .y import A` with module x absent. If the caller's module imports the
name from repo code, the imports are followed by name and the edge is marked
how="name-match": a guess, never reported as type-resolved.

A call that lands on a method of a repo class also gets an edge to each override of it
in the repo's subclasses, how="override": the object may be one of them (see Subclass
overrides).

A call through a module-level dict of repo functions, `T[k](...)`, `T.get(k)(...)` or
`fn = T.get(k); fn(...)`, gets an edge to each function in it, how="dispatch": the key
picks one at run time. OpenAI's function-calling guide dispatches a model's tool calls
this way (`available_functions[name](**args)`), and so do command and handler tables.
The dict's functions are the values of a `T = {...}` literal, and every function a
registering decorator stores into T (`@handles("kind")`, whose body does
`T[kind] = fn`), from any module: job queues and codec registries fill an empty dict
this way. At most MAX_TABLE entries are followed.

Results are cached outside the repo (see the Cache section): a rescan of an unchanged repo
starts no server, and after an edit only the files that could see the change are asked again.

A scan does not ask about every call: Resolver answers only the calls the cross-file layer
asks for, up to SITE_LIMIT of them (see Resolution on demand).
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import sysconfig
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import astuple, dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse

from rowan2 import opengrep
from rowan2.schema import hash_inputs

WINDOW = 256  # definition requests in flight at once
# The server is taken to be stuck after this long with requests out and no answer. It is
# counted from the last answer or request, so a large repo that keeps answering never trips it.
STALL_SECONDS = 300
ALIAS_HOPS = 3
ANALYSIS = {
    "typeCheckingMode": "off",
    "diagnosticMode": "openFilesOnly",
    "autoSearchPaths": True,
    "useLibraryCodeForTypes": True,
}


@dataclass(frozen=True)
class CallEdge:
    caller: str  # module.qualname of the innermost enclosing function
    file: str  # repo-relative POSIX path
    line: int  # 1-based line of the callee name token
    col: int  # 0-based character column of the callee name token
    callee: str | None  # module.qualname; library targets keep their qualified name
    callee_file: str | None  # repo-relative POSIX path; None outside the repo
    callee_line: int | None
    how: str  # "type-resolved" | "name-match" | "override" | "dispatch" | "unresolved"


class LangserverError(RuntimeError):
    pass


def find_langserver() -> Path:
    env = os.environ.get("ROWAN2_PYRIGHT")
    if env:
        path = Path(env).expanduser().resolve()
        if path.is_file() and os.access(path, os.X_OK):
            return path
        raise LangserverError(f"ROWAN2_PYRIGHT={env} is not an executable file")
    # basedpyright is a dependency, so its script sits next to this interpreter's.
    # Look there first: a pipx or uv tool install does not put that folder on PATH.
    scripts = sysconfig.get_path("scripts")
    found = shutil.which("basedpyright-langserver", path=scripts) or shutil.which(
        "basedpyright-langserver"
    )
    if found:
        return Path(found)
    raise LangserverError(
        "basedpyright-langserver not found: install the basedpyright package "
        "or set ROWAN2_PYRIGHT to the langserver's path"
    )


# ---------------------------------------------------------------------------
# Source indexing (pure ast)
# ---------------------------------------------------------------------------


def _lines(text: str) -> list[str]:
    # ast and Pyright both end lines at \r\n, \r or \n (str.splitlines also splits on \f etc.)
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _cols(lines: list[str], line: int, col_bytes: int) -> tuple[int, int]:
    """ast's UTF-8 byte column -> (character column, LSP UTF-16 column)."""
    text = lines[line - 1] if 0 < line <= len(lines) else ""
    if col_bytes >= 0 and text.isascii():
        c = col_bytes if col_bytes <= len(text) else len(text)
        return c, c
    prefix = text.encode("utf-8")[:col_bytes].decode("utf-8", errors="replace")
    return len(prefix), len(prefix.encode("utf-16-le")) // 2


def _iter_stmts(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    """Yield every statement nested inside body without descending into expressions."""
    stack: list[ast.stmt] = list(reversed(body))
    while stack:
        node = stack.pop()
        yield node
        for sub in getattr(node, "cases", ()):
            if sub.body:
                stack.extend(reversed(sub.body))
        for sub in getattr(node, "handlers", ()):
            if sub.body:
                stack.extend(reversed(sub.body))
        for fld in ("finalbody", "orelse", "body"):
            children = getattr(node, fld, None)
            if isinstance(children, list) and children:
                stack.extend(reversed(children))


def _module_name(rel: Path) -> str:
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _external_module(path: Path) -> str | None:
    """Dotted module of a library file: site-packages or a bundled typeshed stub."""
    parts = list(path.with_suffix("").parts)
    if "typeshed-fallback" in parts:  # check first: basedpyright itself is in site-packages
        i = parts.index("typeshed-fallback")
        if parts[i + 1 : i + 2] == ["stdlib"]:
            parts = parts[i + 2 :]
        elif parts[i + 1 : i + 2] == ["stubs"]:
            parts = parts[i + 3 :]  # stubs/<distribution>/<package>/...
        else:
            return None
    elif "site-packages" in parts:
        parts = parts[len(parts) - parts[::-1].index("site-packages") :]
    else:
        return None
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if parts:
        parts[0] = parts[0].removesuffix("-stubs")
    return ".".join(parts) or None


class _Source:
    """One parsed file: def/class/alias name tokens, and module-level name bindings."""

    def __init__(self, path: Path, module: str, is_package: bool, data: bytes | None):
        """data: the file's bytes, or None when it is not to be read (see
        opengrep.read_source); such a file has no tree, as if it did not parse."""
        self.path, self.module, self.is_package = path, module, is_package
        text = "" if data is None else data.decode("utf-8", errors="replace")
        self.lines: list[str] | None = _lines(text)
        self.tree: ast.Module | None = None if data is None else opengrep.parse_python(text)
        # (line, utf16 col) of a name token -> ("def", qualname, line), or for `x = y`
        # ("alias", line, col16, name) of y
        self.tokens: dict[tuple[int, int], tuple] = {}
        # module-level name -> bindings in source order:
        # ("def", qualname, line) | ("import", module, attr) | ("module", module)
        self.bindings: dict[str, list[tuple]] = {}
        self.import_lines: set[int] = set()  # every line an import statement spans
        self.renames: dict[str, set[str]] = {}  # `import a as b`, in any scope: b -> {a}
        self.aliases: dict[str, set[str]] = {}  # `x = y` or `x = m.y`, in any scope: x -> {y}
        # class qualname -> (each base as a dotted name, own method name -> its line)
        self.classes: dict[str, tuple[list[list[str]], dict[str, int]]] = {}
        # module-level `NAME = {"k": f, ...}` -> each value named by a name, dotted
        self.tables: dict[str, list[list[str]]] = {}
        # module-level function -> the module-level dict it stores into (`T[k] = fn`),
        # anywhere in its body: a registering decorator such as `@handles("kind")`
        self.registrars: dict[str, str] = {}
        # module-level functions with decorators: (each decorator, dotted; its def entry)
        self.decorated: list[tuple[list[list[str]], tuple]] = []
        self.has_star_import: bool = False
        self.module_bound: frozenset[str] = frozenset()
        self.dynamic_base_classes: set[str] = set()
        # class qualname -> attr name -> [(pos_index_excl_self_or_None_for_kwonly, param_name, default_dotted)]
        self.injected_params: dict[
            str, dict[str, list[tuple[int | None, str, list[str] | None]]]
        ] = {}
        # class qualname -> attr name -> [direct_non_param_dotted]
        self.direct_attrs: dict[str, dict[str, list[list[str]]]] = {}
        # class qualname -> attr name -> [callable_dotted] for instance/class dispatch dicts
        self.instance_tables: dict[str, dict[str, list[list[str]]]] = {}
        # (callee_dotted, pos_args_dotted, kw_args_dotted, enclosing_class_qual_or_None)
        self.ctor_calls: list[
            tuple[list[str], list[list[str] | None], dict[str, list[str]], str | None]
        ] = []
        if self.tree is not None:
            self._walk(self.tree.body, "")
            self._collect_ctor_calls(self.tree.body, None)
            self._registrations(self.tree.body)
            self.module_bound = frozenset(_scope_bound(self.tree.body) & _BUILTIN_CALLEES.keys())

    def get_lines(self) -> list[str]:
        if self.lines is not None:
            return self.lines
        try:
            text = self.path.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            self.lines = []
            return self.lines
        self.lines = _lines(text)
        return self.lines

    def _registrations(self, body: list[ast.stmt]) -> None:
        """Fill registrars and decorated from the module's top level."""
        names = set()
        for node in body:
            if isinstance(node, ast.Assign):
                names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                names.add(node.target.id)
        for node in body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if names:
                # the function handed to it is a parameter of it or of a function inside it;
                # storing anything else (`CACHE[k] = fn(*a)`) does not register the function
                params: set[str] = set()
                candidates: list[tuple[str, str]] = []
                for n in _iter_stmts([node]):
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for a in (*n.args.posonlyargs, *n.args.args, *n.args.kwonlyargs):
                            params.add(a.arg)
                    elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Name):
                        for t in n.targets:
                            if (
                                isinstance(t, ast.Subscript)
                                and isinstance(t.value, ast.Name)
                                and t.value.id in names
                            ):
                                candidates.append((t.value.id, n.value.id))
                for target_id, value_id in candidates:
                    if value_id in params:
                        self.registrars.setdefault(node.name, target_id)
                        break
            decorators = []
            for d in node.decorator_list:
                dotted = _dotted(d.func if isinstance(d, ast.Call) else d)
                if dotted:
                    decorators.append(dotted)
            if decorators:
                self.decorated.append((decorators, ("def", node.name, node.lineno)))

    def _token(self, line: int, col_bytes: int) -> tuple[int, int]:
        return line, _cols(self.get_lines(), line, col_bytes)[1]

    def _bind(self, prefix: str, name: str, entry: tuple) -> None:
        if not prefix:
            self.bindings.setdefault(name, []).append(entry)

    def _walk(self, body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                q = prefix + node.name
                entry = ("def", q, node.lineno)
                if isinstance(node, ast.ClassDef):
                    # a call on the class runs its own __init__, when it has one
                    for s in node.body:
                        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            if s.name == "__init__":
                                entry = ("def", q + ".__init__", s.lineno)
                kw = {ast.ClassDef: "class ", ast.AsyncFunctionDef: "async def "}
                col = node.col_offset + len(kw.get(type(node), "def "))
                self.tokens[self._token(node.lineno, col)] = entry
                self._bind(prefix, node.name, entry)
                if isinstance(node, ast.ClassDef):
                    bases = [_dotted(_unsubscript(b)) for b in node.bases]
                    if any(b is None for b in bases):
                        self.dynamic_base_classes.add(q)
                    methods = {
                        s.name: s.lineno
                        for s in node.body
                        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))
                    }
                    self.classes[q] = ([b for b in bases if b], methods)
                    self._collect_injected_params(q, node)
                    self._collect_instance_tables(q, node)
                self._walk(node.body, q + ".")
            elif (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, (ast.Name, ast.Attribute))
            ):
                t, v = node.targets[0], node.value
                vcol = v.col_offset if isinstance(v, ast.Name) else _attr_col(v)
                rhs = self._token(v.end_lineno or v.lineno, vcol)
                name = v.id if isinstance(v, ast.Name) else v.attr
                self.tokens[self._token(t.lineno, t.col_offset)] = ("alias", *rhs, name)
                self.aliases.setdefault(t.id, set()).add(name)
            elif (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, (ast.Name, ast.Attribute))
            ):
                # `x = C(...)`: calling x runs C.__call__ (pyasn1's `decode = Decoder()`)
                t, f = node.targets[0], node.value.func
                fcol = f.col_offset if isinstance(f, ast.Name) else _attr_col(f)
                rhs = self._token(f.end_lineno or f.lineno, fcol)
                name = f.id if isinstance(f, ast.Name) else f.attr
                self.tokens[self._token(t.lineno, t.col_offset)] = ("instance", *rhs, name)
            elif (
                not prefix
                and isinstance(node, (ast.Assign, ast.AnnAssign))
                and isinstance(node.value, ast.Dict)
            ):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                values = [_dotted(v) for v in node.value.values if v is not None]
                named = [v for v in values if v]
                if len(targets) == 1 and isinstance(targets[0], ast.Name) and named:
                    self.tables[targets[0].id] = named
            elif isinstance(node, ast.ImportFrom):
                end = node.end_lineno or node.lineno
                self.import_lines.update(range(node.lineno, end + 1))
                base = self._import_base(node)
                for a in node.names:
                    if a.asname:
                        self.renames.setdefault(a.asname, set()).add(a.name.split(".")[-1])
                    if a.name == "*":
                        self.has_star_import = True
                    else:
                        self._bind(prefix, a.asname or a.name, ("import", base, a.name))
            elif isinstance(node, ast.Import):
                end = node.end_lineno or node.lineno
                self.import_lines.update(range(node.lineno, end + 1))
                for a in node.names:
                    if a.asname:
                        self.renames.setdefault(a.asname, set()).add(a.name.split(".")[-1])
                        self._bind(prefix, a.asname, ("module", a.name))
                    else:
                        top = a.name.split(".")[0]
                        self._bind(prefix, top, ("module", top))
            else:  # compound statements: if/for/while/with/try/match bodies
                self._walk(_compound_body(node), prefix)

    def _collect_injected_params(self, qual: str, cls_node: ast.ClassDef) -> None:
        init_fn = next(
            (s for s in cls_node.body if isinstance(s, ast.FunctionDef) and s.name == "__init__"),
            None,
        )
        if init_fn is None:
            return
        args = init_fn.args
        positional = [*args.posonlyargs, *args.args]
        defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
        param_info: dict[str, tuple[int | None, list[str] | None]] = {}
        # Exclude leading `self` parameter (index 0)
        for idx, (arg, default) in enumerate(zip(positional[1:], defaults[1:], strict=True)):
            param_info[arg.arg] = (idx, _dotted(default) if default is not None else None)
        for arg, default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
            param_info[arg.arg] = (None, _dotted(default) if default is not None else None)
        local_bound = _scope_bound(init_fn.body)
        found: dict[str, list[tuple[int | None, str, list[str] | None]]] = {}
        direct: dict[str, list[list[str]]] = {}
        stack: list[ast.stmt] = list(init_fn.body)
        while stack:
            stmt = stack.pop()
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            target = None
            value = None
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Attribute)
            ):
                target, value = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Attribute):
                target, value = stmt.target, stmt.value
            if (
                target is not None
                and value is not None
                and isinstance(target.value, ast.Name)
                and target.value.id == "self"
                and isinstance(value, (ast.Name, ast.Attribute))
            ):
                if isinstance(value, ast.Name) and value.id in param_info:
                    pos_idx, default_dotted = param_info[value.id]
                    entry = (pos_idx, value.id, default_dotted)
                    bucket = found.setdefault(target.attr, [])
                    if entry not in bucket:
                        bucket.append(entry)
                elif not (isinstance(value, ast.Name) and value.id in local_bound):
                    direct_dotted = _dotted(value)
                    if direct_dotted is not None:
                        dbucket = direct.setdefault(target.attr, [])
                        if direct_dotted not in dbucket:
                            dbucket.append(direct_dotted)
                continue
            stack.extend(_compound_body(stmt))
        if found:
            self.injected_params[qual] = found
        if direct:
            self.direct_attrs[qual] = direct

    def _collect_instance_tables(self, qual: str, cls_node: ast.ClassDef) -> None:
        tables: dict[str, list[list[str]]] = {}

        def add_val(attr: str, val: ast.expr | None) -> None:
            if val is None:
                return
            d = _dotted(val)
            if d is None:
                return
            bucket = tables.setdefault(attr, [])
            if d not in bucket:
                bucket.append(d)

        def add_dict(attr: str, dnode: ast.Dict) -> None:
            for v in dnode.values:
                add_val(attr, v)

        for stmt in cls_node.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                t = stmt.targets[0]
                if isinstance(t, ast.Name) and isinstance(stmt.value, ast.Dict):
                    add_dict(t.id, stmt.value)
            elif (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and isinstance(stmt.value, ast.Dict)
            ):
                add_dict(stmt.target.id, stmt.value)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stack: list[ast.stmt] = list(stmt.body)
                while stack:
                    inner = stack.pop()
                    if isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        continue
                    target = None
                    value = None
                    if isinstance(inner, ast.Assign) and len(inner.targets) == 1:
                        target, value = inner.targets[0], inner.value
                    elif isinstance(inner, ast.AnnAssign):
                        target, value = inner.target, inner.value
                    if (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id in ("self", "cls")
                        and isinstance(value, ast.Dict)
                    ):
                        add_dict(target.attr, value)
                        continue
                    if (
                        isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Attribute)
                        and isinstance(target.value.value, ast.Name)
                        and target.value.value.id in ("self", "cls")
                    ):
                        add_val(target.value.attr, value)
                        continue
                    stack.extend(_compound_body(inner))
        if tables:
            self.instance_tables[qual] = tables

    def _collect_ctor_calls(
        self, stmts: list[ast.stmt], enclosing_cls: str | None, prefix: str = ""
    ) -> None:
        def visit_expr(node: ast.AST, cls_q: str | None) -> None:
            if isinstance(node, ast.Lambda):
                return
            if isinstance(node, ast.Call):
                callee = _dotted(node.func)
                if callee is not None:
                    pos_args: list[list[str] | None] = []
                    saw_star = False
                    for a in node.args:
                        if isinstance(a, ast.Starred):
                            saw_star = True
                        pos_args.append(None if saw_star else _dotted(a))
                    kw_args = {
                        k.arg: d
                        for k in node.keywords
                        if k.arg and (d := _dotted(k.value)) is not None
                    }
                    if any(a is not None for a in pos_args) or kw_args:
                        self.ctor_calls.append((callee, pos_args, kw_args, cls_q))
            for child in ast.iter_child_nodes(node):
                visit_expr(child, cls_q)

        for node in stmts:
            if isinstance(node, ast.ClassDef):
                q = prefix + node.name
                for dec in node.decorator_list:
                    visit_expr(dec, enclosing_cls)
                for base in node.bases:
                    visit_expr(base, enclosing_cls)
                self._collect_ctor_calls(node.body, q, q + ".")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = prefix + node.name
                for dec in node.decorator_list:
                    visit_expr(dec, enclosing_cls)
                for default in (*node.args.defaults, *node.args.kw_defaults):
                    if default is not None:
                        visit_expr(default, enclosing_cls)
                self._collect_ctor_calls(node.body, enclosing_cls, q + ".")
            else:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.stmt):
                        self._collect_ctor_calls([child], enclosing_cls, prefix)
                    elif isinstance(child, (ast.ExceptHandler, ast.match_case)):
                        for sub in ast.iter_child_nodes(child):
                            if isinstance(sub, ast.stmt):
                                self._collect_ctor_calls([sub], enclosing_cls, prefix)
                            else:
                                visit_expr(sub, enclosing_cls)
                    else:
                        visit_expr(child, enclosing_cls)

    def _import_base(self, node: ast.ImportFrom) -> str:
        if not node.level:
            return node.module or ""
        parts = self.module.split(".") if self.module else []
        if not self.is_package:
            parts = parts[:-1]
        parts = parts[: max(0, len(parts) - (node.level - 1))]
        if node.module:
            parts.append(node.module)
        return ".".join(parts)


def _unsubscript(node: ast.expr) -> ast.expr:
    """`Base[T]` -> `Base`."""
    return node.value if isinstance(node, ast.Subscript) else node


def _attr_col(node: ast.Attribute) -> int:
    """Byte column of the attribute name in `value.attr`."""
    return (node.end_col_offset or 0) - len(node.attr.encode("utf-8"))


@dataclass(slots=True)
class _Site:
    caller: str
    src: _Source
    line: int
    col: int  # characters
    col16: int  # UTF-16, for the LSP position
    token: str | None  # the callee name: `f` in f(), `run` in a.b.run(); None for x[0]()
    names: list[str] | None  # dotted callee for name matching: ["pkg", "impl", "run_it"]
    dispatch: bool  # a method call on an object (`x.m()`), not on super() and not `m()`
    table: list[str] | None = None  # the dict called through: `T` in T[k](), T.get(k)()
    shadowed: bool = False  # bare builtin name shadowed in an enclosing scope
    getattr_obj: tuple[list[str], str | None] | None = None  # (obj dotted, static attr or None)
    getattr_class: list[str] | None = None  # inferred class dotted name for local/param obj


def _getattr_of(node: ast.expr) -> tuple[list[str], str | None] | None:
    """`(obj_dotted, static_attr_or_None)` for `getattr(obj, name[, default])`."""
    if not (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) in (2, 3)
    ):
        return None
    target = node.args[0]
    obj = _dotted(target.func) if isinstance(target, ast.Call) else _dotted(target)
    if obj is None:
        return None
    attr_node = node.args[1]
    static = (
        attr_node.value
        if isinstance(attr_node, ast.Constant) and isinstance(attr_node.value, str)
        else None
    )
    return obj, static


def _local_assigned(body: list[ast.stmt], extract):
    """Map names assigned in `body` (source order, outside nested defs) via `extract`;
    reassignment to a non-matching value or non-simple target invalidates the name."""
    out: dict = {}
    todo: list[ast.stmt] = list(reversed(body))
    while todo:
        node = todo.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Assign):
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                val = extract(node.value)
                if val is not None:
                    out[node.targets[0].id] = val
                else:
                    out.pop(node.targets[0].id, None)
            else:
                for target in node.targets:
                    for sub in ast.walk(target):
                        if isinstance(sub, ast.Name):
                            out.pop(sub.id, None)
            continue
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                val = extract(node.value)
                if val is not None:
                    out[node.target.id] = val
                else:
                    out.pop(node.target.id, None)
            continue
        todo.extend(reversed(_compound_body(node)))
    return out


def _local_getattrs(body: list[ast.stmt]) -> dict[str, tuple[list[str], str | None]]:
    """Names a function assigns from `getattr(obj, name)` outside nested defs."""
    return _local_assigned(body, _getattr_of)


def _local_var_types(node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, list[str]]:
    """Simple local/param name -> class dotted name from annotations or `x = Cls(...)`.
    Drops names assigned conflicting types."""
    out: dict[str, list[str] | None] = {}

    def record(name: str, cls_d: list[str] | None) -> None:
        if cls_d is None:
            return
        if name in out and out[name] != cls_d:
            out[name] = None
        elif name not in out:
            out[name] = cls_d

    for p in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
        if p.annotation is not None:
            record(p.arg, _dotted(_unsubscript(p.annotation)))
    todo: list[ast.stmt] = list(node.body)
    while todo:
        stmt = todo.pop()
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            if stmt.annotation is not None:
                record(stmt.target.id, _dotted(_unsubscript(stmt.annotation)))
            if isinstance(stmt.value, ast.Call):
                record(stmt.target.id, _dotted(stmt.value.func))
        elif (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Call)
        ):
            record(stmt.targets[0].id, _dotted(stmt.value.func))
        todo.extend(_compound_body(stmt))
    return {k: v for k, v in out.items() if v is not None}


def _table_of(node: ast.expr) -> list[str] | None:
    """`T` in `T[k]` or `T.get(k)`, dotted."""
    if isinstance(node, ast.Subscript):
        return _dotted(node.value)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return _dotted(node.func.value) if node.func.attr == "get" else None
    return None


def _compound_body(node: ast.stmt) -> list[ast.stmt]:
    """Direct child statements of a compound statement (if/for/while/with/try/match)."""
    inner: list[ast.stmt] = []
    for fld in ("body", "orelse", "finalbody"):
        children = getattr(node, fld, None)
        if isinstance(children, list):
            inner.extend(s for s in children if isinstance(s, ast.stmt))
    for sub in getattr(node, "handlers", ()):
        inner.extend(sub.body)
    for sub in getattr(node, "cases", ()):
        inner.extend(sub.body)
    return inner


def _local_tables(body: list[ast.stmt]) -> dict[str, list[str]]:
    """Names a function assigns from a dict lookup, `fn = T.get(k)`, outside nested defs."""
    return _local_assigned(body, _table_of)


def _scope_bound(body: list[ast.stmt]) -> set[str]:
    """Every name bound inside `body` without descending into nested functions or classes."""
    out: set[str] = set()
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(node.name)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            out.add(node.id)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            out.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            out.add(node.rest)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            out |= {(a.asname or a.name).split(".")[0] for a in node.names}
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            out |= set(node.names)
        stack.extend(ast.iter_child_nodes(node))
    return out


def _args_bound(a: ast.arguments) -> frozenset[str]:
    return frozenset(
        p.arg
        for p in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg)
        if p is not None and p.arg in _BUILTIN_CALLEES
    )


def _func_bound(node: ast.FunctionDef | ast.AsyncFunctionDef) -> frozenset[str]:
    return _args_bound(node.args) | (_scope_bound(node.body) & _BUILTIN_CALLEES.keys())


class _Sites(ast.NodeVisitor):
    """Calls inside a function or method, each attributed to its innermost function."""

    def __init__(self, src: _Source):
        self.src = src
        self.lines = src.get_lines()
        self.stack: list[tuple[str, bool]] = []  # (name, is_function)
        self.caller_stack: list[str] = []  # qualified name of each enclosing function
        self.out: list[_Site] = []
        self.locals: list[dict[str, list[str]]] = []  # each function's _local_tables
        self.local_getattrs: list[dict[str, tuple[list[str], str | None]]] = []
        self.local_types: list[dict[str, list[str]]] = []
        self.bound_stack: list[frozenset[str]] = []

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # decorators, defaults and annotations run in the enclosing scope
        for n in [*node.decorator_list, node.args, node.returns]:
            if n is not None:
                self.visit(n)
        parent_bound = self.bound_stack[-1] if self.bound_stack else frozenset()
        self.bound_stack.append(parent_bound | _func_bound(node))
        self.local_types.append(_local_var_types(node))
        self._body(node.name, True, node.body)
        self.local_types.pop()
        self.bound_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self.visit(node.args)
        parent_bound = self.bound_stack[-1] if self.bound_stack else frozenset()
        self.bound_stack.append(parent_bound | _args_bound(node.args))
        self.visit(node.body)
        self.bound_stack.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for n in [*node.decorator_list, *node.bases, *node.keywords]:
            self.visit(n)
        if not self.bound_stack:
            self._body(node.name, False, node.body)
            return
        # Direct class-body bindings shadow builtins only inside non-def statements
        # of the class body, never inside its methods (Python scoping rule).
        cls_bound = _scope_bound(node.body) & _BUILTIN_CALLEES.keys()
        outer = self.bound_stack[-1]
        self.stack.append((node.name, False))
        for s in node.body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.bound_stack.append(outer | cls_bound)
                for n in [*s.decorator_list, s.args, s.returns]:
                    if n is not None:
                        self.visit(n)
                self.bound_stack.pop()
                self.bound_stack.append(outer | _func_bound(s))
                self.local_types.append(_local_var_types(s))
                self._body(s.name, True, s.body)
                self.local_types.pop()
                self.bound_stack.pop()
            else:
                self.bound_stack.append(outer | cls_bound)
                self.visit(s)
                self.bound_stack.pop()
        self.stack.pop()

    def _body(self, name: str, is_function: bool, body: list[ast.stmt]) -> None:
        self.stack.append((name, is_function))
        if is_function:
            self.locals.append(_local_tables(body))
            self.local_getattrs.append(_local_getattrs(body))
            self.caller_stack.append(_qualify(self.src.module, ".".join(n for n, _ in self.stack)))
        for s in body:
            self.visit(s)
        if is_function:
            self.caller_stack.pop()
            self.local_getattrs.pop()
            self.locals.pop()
        self.stack.pop()

    def visit_Call(self, node: ast.Call) -> None:
        if self.caller_stack:
            caller = self.caller_stack[-1]
            active_bound = self.bound_stack[-1] if self.bound_stack else frozenset()
            f = node.func
            if isinstance(f, ast.Attribute):
                line, col_bytes = f.end_lineno or f.lineno, _attr_col(f)
            else:
                line, col_bytes = f.lineno, f.col_offset
            col, col16 = _cols(self.lines, line, col_bytes)
            token = f.id if isinstance(f, ast.Name) else getattr(f, "attr", None)
            dispatch = isinstance(f, ast.Attribute) and not (
                isinstance(f.value, ast.Call)
                and isinstance(f.value.func, ast.Name)
                and f.value.func.id == "super"
            )
            shadowed = isinstance(f, ast.Name) and f.id in active_bound
            site = _Site(caller, self.src, line, col, col16, token, _dotted(f), dispatch)
            site.shadowed = shadowed
            if isinstance(f, ast.Name):
                site.table = self.locals[-1].get(f.id) if self.locals else None
                site.getattr_obj = (
                    self.local_getattrs[-1].get(f.id) if self.local_getattrs else None
                )
            else:
                site.table = _table_of(f)
                site.getattr_obj = _getattr_of(f)
            if site.getattr_obj is not None and len(site.getattr_obj[0]) == 1 and self.local_types:
                site.getattr_class = self.local_types[-1].get(site.getattr_obj[0][0])
            self.out.append(site)
            target = run_target(node)
            if target is not None:  # the callable it calls, as if called right there
                if isinstance(target, ast.Attribute):
                    line, col_bytes = target.end_lineno or target.lineno, _attr_col(target)
                    name = target.attr
                else:
                    line, col_bytes, name = target.lineno, target.col_offset, target.id
                col, col16 = _cols(self.lines, line, col_bytes)
                dispatch = isinstance(target, ast.Attribute)
                t_site = _Site(caller, self.src, line, col, col16, name, _dotted(target), dispatch)
                t_site.shadowed = isinstance(target, ast.Name) and target.id in active_bound
                self.out.append(t_site)
        self.generic_visit(node)


# Library calls that call the callable handed to them with the arguments after it, in
# another thread or after the response: FastAPI and Starlette's run_in_threadpool and
# BackgroundTasks.add_task, and asyncio.to_thread (name -> position of the callable).
# open-webui hands request input to repo code through run_in_threadpool
# (`run_in_threadpool(validate_url, req.url)`), letta through asyncio.to_thread. The
# call is followed as a call of the callable, with the arguments after it bound to its
# parameters (rowan2.crossfile's index does the same).
RUNNERS = {"run_in_threadpool": 0, "add_task": 0, "to_thread": 0}


def run_target(node: ast.Call) -> ast.Name | ast.Attribute | None:
    """The function or method a RUNNERS call calls, when it is named by a name."""
    f = node.func
    name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
    at = RUNNERS.get(name or "")
    if at is None or len(node.args) <= at:
        return None
    if any(isinstance(a, ast.Starred) for a in node.args[: at + 1]):
        return None
    target = node.args[at]
    return target if isinstance(target, (ast.Name, ast.Attribute)) else None


def _dotted(node: ast.expr) -> list[str] | None:
    names: list[str] = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return [node.id, *reversed(names)]


def _py_files(root: Path) -> list[Path]:
    """The files the in-file scan sees, in Path order (a package before a same-named module)."""
    return sorted(root / f for f in opengrep.discover(root, {"python"})[1])


class _Repo:
    def __init__(self, root: Path):
        self.root = root
        self.files: dict[Path, _Source] = {}
        self.modules: dict[str, _Source] = {}
        self.sites: list[_Site] = []  # every call inside a function, file by file
        for p in _py_files(root):
            rel = p.relative_to(root)
            src = _Source(
                p, _module_name(rel), p.name == "__init__.py", opengrep.read_source(p, root)
            )
            self.files[p] = src
            self.modules.setdefault(src.module, src)
            if src.tree is not None:
                visitor = _Sites(src)
                visitor.visit(src.tree)
                self.sites += visitor.out
                # The syntax trees and split source lines are most of the memory on a
                # large repo; lines reload lazily in _named only for queried targets.
                src.tree = None
            src.lines = None
        self.external: dict[Path, _Source | None] = {}
        self.suffixes: dict[str, list[str]] | None = None  # built when a loose lookup asks
        # (module, dict name) -> functions a registering decorator stores in that dict,
        # from any module: `@handles("kind")` in one file fills HANDLERS in another
        self.registered: dict[tuple[str, str], list[tuple[_Source, tuple]]] = {}
        for src in self.files.values():
            for decorators, entry in src.decorated:
                for names in decorators:
                    hit = self.name_match(src, names)
                    if hit is None:
                        continue
                    owner, (_, qualname, _) = hit
                    table = owner.registrars.get(qualname)
                    if table is not None:
                        found = self.registered.setdefault((owner.module, table), [])
                        if (src, entry) not in found:
                            found.append((src, entry))

    def rel(self, src: _Source) -> str:
        return src.path.relative_to(self.root).as_posix()

    def source_at(self, path: Path) -> tuple[_Source | None, bool]:
        """(parsed file, is repo code) for a definition location."""
        if path in self.files:
            return self.files[path], True
        if path not in self.external:
            module = _external_module(path)
            data = opengrep.read_source(path) if module is not None else None
            self.external[path] = _Source(path, module, False, data) if data is not None else None
        return self.external[path], False

    def name_match(
        self, src: _Source, names: list[str], seen: set[str] | None = None, loose: bool = False
    ) -> tuple[_Source, tuple] | None:
        """Follow the caller module's bindings and repo imports by name, repo code only.
        `seen` collects every name the target is imported under on the way: the last part
        only, since `request` in `request.args.get` names a module or object, never the
        function called. `loose` also takes a module by the one repo module whose dotted
        name ends with it, as an import of a package under src/ is written."""
        seen = set() if seen is None else seen
        last = len(names) - 1
        hit = self._lookup(src.module, names[0], seen if last == 0 else set(), 0, loose)
        for i, attr in enumerate(names[1:], 1):
            if hit is None or hit[1][0] != "module":
                return None
            hit = self._lookup(hit[1][1], attr, seen if i == last else set(), 0, loose)
        if hit is None or hit[1][0] != "def":
            return None
        return hit

    def _lookup(
        self, module: str, name: str, seen: set[str], depth: int, loose: bool = False
    ) -> tuple[_Source, tuple] | None:
        src = self._module(module, loose)
        if src is None or depth > 8:
            return None
        for b in src.bindings.get(name, []):
            if b[0] == "def":
                return src, b
            if b[0] == "module" and self._module(b[1], loose):
                return src, b
            if b[0] == "import":
                seen.add(b[2])
                hit = self._lookup(b[1], b[2], seen, depth + 1, loose)
                if hit is None and self._module(f"{b[1]}.{b[2]}", loose):
                    hit = src, ("module", f"{b[1]}.{b[2]}")
                if hit:
                    return hit
        return None

    def _module(self, name: str, loose: bool) -> _Source | None:
        src = self.modules.get(name)
        if src is None and loose and name:
            if self.suffixes is None:
                self.suffixes = {}
                for module in self.modules:
                    parts = module.split(".")
                    for i in range(1, len(parts)):
                        self.suffixes.setdefault(".".join(parts[i:]), []).append(module)
            found = self.suffixes.get(name, [])
            if len(found) == 1:
                src = self.modules[found[0]]
        return src

    def dispatch(self, src: _Source, table: list[str]) -> list[tuple[_Source, tuple]]:
        """The repo functions in the module-level dict `table` names from src, as name
        matching finds them: `T`, imported or the module's own, or `mod.T`."""
        owner, name = None, table[-1]
        if len(table) == 1 and (name in src.tables or (src.module, name) in self.registered):
            owner = src
        elif len(table) == 1:
            for b in src.bindings.get(name, []):
                if b[0] == "import":
                    owner = self._module(b[1], True)
        elif len(table) == 2:
            for b in src.bindings.get(table[0], []):
                if b[0] == "module":
                    owner = self._module(b[1], True)
                elif b[0] == "import":
                    owner = self._module(f"{b[1]}.{b[2]}", True)
        values = owner.tables.get(name, []) if owner is not None else []
        out = []
        for v in values[:MAX_TABLE]:
            hit = self.name_match(owner, v)
            if hit is not None and hit not in out:
                out.append(hit)
        if owner is not None:
            for hit in self.registered.get((owner.module, name), []):
                if hit not in out and len(out) < MAX_TABLE:
                    out.append(hit)
        return out

    def known_as(self, src: _Source, token: str, names: list[str] | None) -> set[str]:
        """Names a definition may carry when called as `token` from src: the token itself,
        plus the originals of `import x as token` and of renaming re-exports in the repo."""
        out = {token} | src.renames.get(token, set())
        if names:
            self.name_match(src, names, out)
        return out


# ---------------------------------------------------------------------------
# Language server client, with pipelined requests
# ---------------------------------------------------------------------------


class _Lsp:
    def __init__(
        self,
        exe: Path,
        root: Path,
        python: Path | None,
        keep_open: bool = False,
        budget_s: float | None = None,
    ):
        self.root, self.python = root, python
        # Files stay open once opened. Pyright sometimes answers nothing at a call in a
        # file opened again after a close (a loop variable's method, on the resolver's
        # fixtures), so a server asked about one file more than once keeps it open.
        self.keep_open = keep_open
        self.budget_s = budget_s
        self.deadline = None if budget_s is None else time.monotonic() + budget_s
        self.open: set[Path] = set()
        self.proc = subprocess.Popen(  # noqa: S603 (the langserver binary, no shell)
            [str(exe), "--stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=os.name != "nt",
        )
        self.next_id = 0
        self.replies: dict[int, dict] = {}
        self.cv = threading.Condition()
        self.window = threading.Semaphore(WINDOW)
        self.progress = time.monotonic()
        self.dead = False
        self.error = "exited unexpectedly"
        # Only the writer thread writes. If the reader wrote its replies to the server's
        # requests itself, it could block behind a large didOpen while the server blocks
        # writing to a reader that has stopped reading.
        self.outbox: queue.SimpleQueue[bytes | None] = queue.SimpleQueue()
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._write, daemon=True).start()

    def _send(self, msg: dict) -> None:
        body = json.dumps(msg).encode()
        self.outbox.put(b"Content-Length: %d\r\n\r\n" % len(body) + body)

    def _write(self) -> None:
        stdin = self.proc.stdin
        assert stdin is not None
        try:
            while (data := self.outbox.get()) is not None:
                stdin.write(data)
                stdin.flush()
        except OSError:
            pass  # the server is gone; the reader sees its output end

    def _read(self) -> None:
        out = self.proc.stdout
        assert out is not None
        try:
            while True:
                length = 0
                while line := out.readline().strip():
                    key, _, value = line.partition(b":")
                    if key.lower() == b"content-length":
                        length = int(value)
                if not length:
                    break
                msg = json.loads(out.read(length))
                if "method" in msg and "id" in msg:
                    self._answer(msg)
                elif "id" in msg:
                    with self.cv:
                        self.replies[msg["id"]] = msg
                        self.progress = time.monotonic()
                        self.cv.notify_all()
                    self.window.release()
        except Exception as exc:  # any bad frame ends the connection
            self.error = f"sent a malformed message ({type(exc).__name__})"
        finally:
            with self.cv:
                self.dead = True
                self.cv.notify_all()
            for _ in range(WINDOW):  # unblock a sender waiting for a free slot
                self.window.release()

    def _answer(self, msg: dict) -> None:
        """Reply to the server's own requests; only workspace/configuration matters."""
        result = None
        if msg["method"] == "workspace/configuration":
            result = []
            for item in msg["params"]["items"]:
                section = item.get("section") or ""
                if section == "python":
                    # Always name the interpreter. Left unset, the server picks up a
                    # .venv inside the scanned repo and runs its python, which would
                    # execute the repo's own code.
                    result.append({"pythonPath": str(self.python or sys.executable)})
                elif section.endswith("analysis"):
                    result.append(ANALYSIS)
                else:
                    result.append({})
        self._send({"jsonrpc": "2.0", "id": msg["id"], "result": result})

    def _kill(self) -> None:
        if os.name == "nt":
            self.proc.kill()
        else:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                # macOS refuses a group holding a zombie; still stop the child itself.
                self.proc.kill()

    def _stuck(self) -> LangserverError:
        self._kill()
        return LangserverError(f"basedpyright-langserver gave no answer for {STALL_SECONDS}s")

    def _check_budget(self) -> None:
        if self.deadline is not None and time.monotonic() > self.deadline:
            self._kill()
            raise LangserverError(
                f"basedpyright-langserver exceeded cross-file time budget ({int(self.budget_s or 0)}s)"
            )

    def request(self, method: str, params: dict | None) -> int:
        self._check_budget()
        acquire_timeout = float(STALL_SECONDS)
        if self.deadline is not None:
            acquire_timeout = max(0.0, min(acquire_timeout, self.deadline - time.monotonic()))
        if not self.window.acquire(timeout=acquire_timeout):
            self._check_budget()
            raise self._stuck()
        if self.dead:
            raise LangserverError(f"basedpyright-langserver {self.error}")
        self.next_id += 1
        self.progress = time.monotonic()
        self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        return self.next_id

    def wait(self, ids: list[int], timeout: float | None = None) -> list:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self.cv:
            for i in ids:
                while i not in self.replies:
                    if self.dead:
                        raise LangserverError(f"basedpyright-langserver {self.error}")
                    self._check_budget()
                    now = time.monotonic()
                    if deadline is not None and now > deadline:
                        raise LangserverError("basedpyright-langserver stopped answering")
                    if now - self.progress > STALL_SECONDS:
                        raise self._stuck()
                    wait_s = 1.0
                    if self.deadline is not None:
                        wait_s = max(0.01, min(wait_s, self.deadline - now))
                    self.cv.wait(wait_s)
            return [self.replies.pop(i).get("result") for i in ids]

    def notify(self, method: str, params: dict | None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def start(self) -> None:
        uri = self.root.as_uri()
        rid = self.request(
            "initialize",
            {
                "processId": os.getpid(),
                "rootUri": uri,
                "workspaceFolders": [{"uri": uri, "name": "root"}],
                "capabilities": {
                    "workspace": {"configuration": True},
                    "textDocument": {"definition": {"linkSupport": False}},
                },
            },
        )
        self.wait([rid])
        self.notify("initialized", {})

    def definitions(self, queries: list[tuple[Path, int, int]]) -> list[list[dict]]:
        """Pipelined textDocument/definition at each (file, 1-based line, UTF-16 col)."""
        self._check_budget()
        # Pyright answers only for open files, and a file closed before its answers come back
        # gets none. So each file stays open until its last answer arrives; keeping every
        # file open instead costs far more memory on a large repo.
        by_file: dict[Path, list[int]] = {}
        for i, (path, _, _) in enumerate(queries):
            by_file.setdefault(path, []).append(i)
        ids = [0] * len(queries)
        still_open: list[tuple[Path, list[int]]] = []
        for path, indexes in by_file.items():
            if path not in self.open:
                data = opengrep.read_source(path)
                text = "" if data is None else data.decode("utf-8", errors="replace")
                doc = {"uri": path.as_uri(), "languageId": "python", "version": 1, "text": text}
                self.notify("textDocument/didOpen", {"textDocument": doc})
                self.open.add(path)
            for i in indexes:
                _, line, col16 = queries[i]
                position = {"line": line - 1, "character": col16}
                ids[i] = self.request(
                    "textDocument/definition",
                    {"textDocument": {"uri": path.as_uri()}, "position": position},
                )
            still_open.append((path, [ids[i] for i in indexes]))
            with self.cv:
                done = [f for f in still_open if all(i in self.replies for i in f[1])]
            for f in done:
                still_open.remove(f)
                self._close(f[0])
        results = self.wait(ids)
        for f in still_open:
            self._close(f[0])
        out = []
        for result in results:
            locs = result if isinstance(result, list) else [result] if result else []
            out.append(sorted(locs, key=lambda d: (d["uri"], _pos(d))))
        return out

    def _close(self, path: Path) -> None:
        if self.keep_open:
            return
        self.open.discard(path)
        self.notify("textDocument/didClose", {"textDocument": {"uri": path.as_uri()}})

    def stop(self) -> None:
        try:
            if not self.dead:
                self.wait([self.request("shutdown", None)], timeout=30)
                self.notify("exit", None)
            self.proc.wait(timeout=10)
        except (LangserverError, OSError, subprocess.TimeoutExpired):
            self._kill()
            self.proc.wait()
        self.outbox.put(None)


def _qualify(module: str, qualname: str) -> str:
    return f"{module}.{qualname}" if module else qualname


def _pos(loc: dict) -> tuple[int, int]:
    start = loc["range"]["start"]
    return start["line"] + 1, start["character"]


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


def resolve_calls(root: Path, python: Path | None = None, cache: bool = True) -> list[CallEdge]:
    """CallEdges for every call inside a function or method in root's .py files.

    Usually one edge per call. A call on a union-typed receiver (`a: A | B; a.run()`)
    gets one edge per repo method Pyright names, since any of them may run.
    `python` is the project's interpreter, so Pyright can see installed dependencies.
    Every failure, the langserver's or a malformed answer, is raised as LangserverError.
    `cache=False` neither reads nor writes the cache.
    """
    return Resolver(root, python, cache).all()


def _resolve(
    root: Path, python: Path | None, repo: _Repo, reuse: dict[str, list[CallEdge]] | None = None
) -> list[CallEdge]:
    """Edges for every repo file, taking a file's from `reuse` when it is there."""
    reuse = reuse or {}
    exe = find_langserver()
    sites = [s for s in repo.sites if repo.rel(s.src) not in reuse]
    lsp = _Lsp(exe, root, python) if _needs_lsp(sites, repo) else None
    try:
        if lsp is not None:
            lsp.start()
        found = _answer(lsp, repo, sites)
    finally:
        if lsp is not None:
            lsp.stop()
    edges = [e for file_edges in reuse.values() for e in file_edges]
    edges += [e for site_edges in found for e in site_edges]
    edges.sort(key=_order)
    return edges


# Unshadowed bare builtins whose exact CallEdge callee string matches basedpyright.
_BUILTIN_CALLEES: dict[str, str] = {
    "len": "builtins.len",
    "isinstance": "builtins.isinstance",
    "str": "builtins.str",
    "int": "builtins.int",
    "list": "builtins.list.__init__",
    "dict": "builtins.dict.__init__",
    "set": "builtins.set.__init__",
    "tuple": "builtins.tuple",
    "any": "builtins.any",
    "all": "builtins.all",
    "sorted": "builtins.sorted",
    "range": "builtins.range",
    "enumerate": "builtins.enumerate",
    "zip": "builtins.zip",
    "print": "builtins.print",
    "ValueError": "builtins.ValueError",
    "RuntimeError": "builtins.RuntimeError",
    "Exception": "builtins.Exception",
    "getattr": "builtins.getattr",
    "hasattr": "builtins.hasattr",
    "setattr": "builtins.setattr",
    "object": "builtins.object.__init__",
    "min": "builtins.min",
    "max": "builtins.max",
    "sum": "builtins.sum",
    "abs": "builtins.abs",
    "bool": "builtins.bool",
    "float": "builtins.float",
    "bytes": "builtins.bytes",
    "repr": "builtins.repr",
    "hash": "builtins.hash",
    "id": "builtins.id",
    "type": "builtins.type.__init__",
    "open": "builtins.open",
    "iter": "builtins.iter",
    "next": "builtins.next",
    "reversed": "builtins.reversed",
    "map": "builtins.map",
    "filter": "builtins.filter",
    "frozenset": "builtins.frozenset",
}


def _needs_lsp(sites, repo: _Repo) -> bool:
    return any(s.token and _fast_builtin_edge(s, repo) is None for s in sites)


def _fast_builtin_edge(site: _Site, repo: _Repo) -> CallEdge | None:
    if (
        site.dispatch
        or site.table
        or site.shadowed
        or not site.names
        or len(site.names) != 1
        or site.src.has_star_import
    ):
        return None
    name = site.names[0]
    callee = _BUILTIN_CALLEES.get(name)
    if callee is None or name in site.src.module_bound:
        return None
    return CallEdge(
        site.caller, repo.rel(site.src), site.line, site.col, callee, None, None, "type-resolved"
    )


def _answer(lsp: _Lsp | None, repo: _Repo, sites: list[_Site]) -> list[list[CallEdge]]:
    """Each site's edges. `lsp` is a started server, or None when no site has a name."""
    fast: dict[int, CallEdge] = {}
    asked = []
    for i, s in enumerate(sites):
        if not s.token:
            continue  # x[0]() has no name to look up
        edge = _fast_builtin_edge(s, repo)
        if edge is not None:
            fast[i] = edge
        else:
            asked.append(i)
    answers: list[list[dict]] = [[] for _ in sites]
    targets: list[list[tuple]] = [[] for _ in sites]
    if asked:
        assert lsp is not None
        queries = [(sites[i].src.path, sites[i].line, sites[i].col16) for i in asked]
        for i, locs in zip(asked, lsp.definitions(queries), strict=True):
            site = sites[i]
            names = repo.known_as(site.src, site.token or "", site.names)
            answers[i] = _named(repo, locs, names)
        targets = _follow_aliases(lsp, repo, answers)

    out = []
    for idx, (site, found, locs) in enumerate(zip(sites, targets, answers, strict=True)):
        if idx in fast:
            out.append([fast[idx]])
            continue
        file = repo.rel(site.src)
        how = "type-resolved"
        if not found and site.names and _gave_up(repo, locs):
            hit = repo.name_match(site.src, site.names)
            if hit is not None:
                found, how = [(hit[0], True, hit[1])], "name-match"
        if not found and site.table:
            found, how = (
                [(s, True, entry) for s, entry in repo.dispatch(site.src, site.table)],
                "dispatch",
            )
        at = (site.caller, file, site.line, site.col)
        edges = []
        for src, in_repo, (_, qualname, line) in found:
            callee_file, callee_line = (repo.rel(src), line) if in_repo else (None, None)
            edges.append(
                CallEdge(*at, _qualify(src.module, qualname), callee_file, callee_line, how)
            )
        out.append(edges or [CallEdge(*at, None, None, None, "unresolved")])
    return out


# ---------------------------------------------------------------------------
# Resolution on demand
#
# Asking about every call takes about as long as the repo has calls: on vllm (230,000
# calls) well over half an hour, while the cross-file layer follows a small part of them,
# the calls made in or into functions that can be on a source-to-sink path (on langflow
# 23,000 of 133,000). So a scan's Resolver answers only the calls the cross-file layer
# asks for (rowan2.crossfile.demand), and never more than SITE_LIMIT of them. Each call's
# answer does not depend on which other calls are asked, so a call asked gets the edges a
# whole-repo run gives it. A call asked past SITE_LIMIT counts in calls_unresolved and
# bounds_hit; a call never asked is on no path the walks follow, so it counts nowhere.
# ---------------------------------------------------------------------------

SITE_LIMIT = 150_000  # langflow, the largest repo measured whole, has 133,000
MAX_TABLE = 64  # dispatch-table entries followed from one call


def _def_names(qualname: str) -> set[str]:
    """The names a call to a function can be written with: its own, and a class's for
    its constructor."""
    parts = qualname.split(".")
    if parts[-1] == "__init__" and len(parts) > 1:
        return {parts[-1], parts[-2]}
    return {parts[-1]}


class Resolver:
    """One repo's calls, resolved as asked (calls_in, calls_to), which is how a scan
    asks, or all at once (all()), which the tests and debugging use.

    The language server started for asked calls stays up between questions, since one
    question often leads to the next; close() stops it and saves what was resolved to
    the cache, and a later question starts it again. Every failure is raised as
    LangserverError.
    """

    def __init__(
        self,
        root: Path,
        python: Path | None = None,
        cache: bool = True,
        budget_s: float | None = None,
    ):
        try:
            self.root = Path(root).resolve()
            self.exe = find_langserver()
            self.repo = _Repo(self.root)
        except (OSError, ValueError, LookupError, TypeError) as exc:
            raise _failed(exc) from exc
        self.python, self.cache = python, cache
        self.budget_s = budget_s
        self.deadline = None if budget_s is None else time.monotonic() + budget_s
        self.done: dict[int, list[CallEdge]] = {}  # site index -> its edges
        self.extra: dict[int, list[CallEdge]] = {}  # site index -> its override edges
        self.classes: _Classes | None = None  # built when asked
        self._injected_indexed: bool = False
        self.skipped: set[int] = set()  # asked for past SITE_LIMIT
        self.failed: set[int] = set()  # asked for when the server failed
        self.lsp: _Lsp | None = None
        self.by_caller: dict[tuple[str, str], list[int]] | None = None  # built when asked
        self.by_name: dict[str, list[int]] = {}
        self.cached: dict[str, dict[tuple[int, int], list[CallEdge]]] = {}
        self.complete: set[str] = set()  # files the cache holds every call of
        self.saved: tuple | None = None  # (store, env, tree) once the cache is read

    def all(self) -> list[CallEdge]:
        """Every call's edges, through the cache."""
        try:
            if self.cache:
                return _with_overrides(self.repo, _cached(self.root, self.python, self.repo))
            return _with_overrides(self.repo, _resolve(self.root, self.python, self.repo))
        except (OSError, ValueError, LookupError, TypeError) as exc:
            raise _failed(exc) from exc

    def calls_in(self, funcs: set[tuple[str, str]]) -> list[CallEdge]:
        """The edges of the calls made in these (file, qualname) functions."""
        self._index()
        assert self.by_caller is not None
        return self._ask(i for f in funcs for i in self.by_caller.get(f, []))

    def _keep_init_site(self, site_idx: int, target_classes: set[_Class]) -> bool:
        site = self.repo.sites[site_idx]
        if site.dispatch or site.token != "__init__" or site.names is not None:  # noqa: S105
            return True
        self.classes = self.classes or _Classes(self.repo)
        caller = site.caller[len(site.src.module) + 1 :] if site.src.module else site.caller
        own_cls = caller.rpartition(".")[0]
        if own_cls not in site.src.classes:
            return True
        own = (site.src, own_cls)
        ancestors = [own, *self.classes._closure(own, self.classes.parents)]
        if any(c in target_classes for c in ancestors[1:]):
            return True
        # Keep if any class in the hierarchy has a dynamic or external/unresolved base.
        for c_src, c_q in ancestors:
            if c_q in c_src.dynamic_base_classes:
                return True
            if any(
                b != ["object"] and self.classes._base(c_src, b) is None
                for b in c_src.classes[c_q][0]
            ):
                return True
        return False

    def calls_to(self, funcs: set[tuple[str, str]]) -> list[CallEdge]:
        """The edges of the calls into these (file, qualname) functions. Every call that
        may land on one is asked about: a call written with its name, or with a name an
        import or an `x = y` makes stand for it (the names _named lets through)."""
        self._index()
        self._index_injected()
        names = {n for _, qualname in funcs for n in _def_names(qualname)}
        target_classes: set[_Class] = set()
        for f, q in funcs:
            if not q.endswith(".__init__"):
                continue
            src = self.repo.files.get(self.repo.root / f)
            if src is None:
                continue
            qual = q[len(src.module) + 1 :] if src.module and q.startswith(src.module + ".") else q
            target_classes.add((src, qual.removesuffix(".__init__")))
        indexes = [
            i
            for n in names
            for i in self.by_name.get(n, [])
            if n != "__init__" or not target_classes or self._keep_init_site(i, target_classes)
        ]
        edges = self._ask(indexes)
        return [e for e in edges if (e.callee_file, e.callee) in funcs]

    def calls_named(self, names: list[str], keep: Callable[[str, str], bool]) -> list[CallEdge]:
        """The edges of the calls written with one of these names, or with a name an
        import or an `x = y` makes stand for it, in a file where keep(file, name)
        holds. All are asked at once, as calls_to asks."""
        self._index()
        self._index_injected()
        return self._ask(
            i
            for name in names
            for i in self.by_name.get(name, [])
            if keep(self.repo.rel(self.repo.sites[i].src), name)
        )

    def edges(self) -> list[CallEdge]:
        """Every edge resolved so far."""
        out: list[CallEdge] = []
        for i, found in self.done.items():
            out.extend(_merge_extra(found, self.extra.get(i, [])))
        return sorted(out, key=_order)

    def unresolved(self) -> int:
        """The calls asked about but never resolved: past SITE_LIMIT, or when the server
        failed. A call never asked about is on no path a walk follows, so it is no gap."""
        return len((self.skipped | self.failed) - self.done.keys())

    def bounded(self) -> int:
        """The calls asked about past SITE_LIMIT."""
        return len(self.skipped)

    def close(self) -> None:
        self._stop()
        if self.saved is not None:
            self._write_cache()

    def _stop(self) -> None:
        if self.lsp is not None:
            self.lsp.stop()
            self.lsp = None

    def _index(self) -> None:
        if self.by_caller is not None:
            return
        self.by_caller = {}
        graph: dict[str, set[str]] = {}  # name -> names it may stand for
        for src in self.repo.files.values():
            for table in (src.renames, src.aliases):
                for name, targets in table.items():
                    graph.setdefault(name, set()).update(targets)
        reach: dict[str, set[str]] = {}
        for i, site in enumerate(self.repo.sites):
            self.by_caller.setdefault((self.repo.rel(site.src), site.caller), []).append(i)
            names: set[str] = set()
            for start in {site.token, *(site.names or [])} - {None}:
                if start not in reach:
                    reach[start] = _reach(start, graph)
                names |= reach[start]
            for name in names:
                self.by_name.setdefault(name, []).append(i)
        if self.cache:
            try:
                self._read_cache()
            except OSError:  # an unreadable library or config file: run without the cache
                self.saved = None

    def _index_injected(self) -> None:
        if self._injected_indexed:
            return
        self._injected_indexed = True
        self.classes = self.classes or _Classes(self.repo)
        seen: dict[str, set[int]] = {}
        for i, site in enumerate(self.repo.sites):
            extra_targets = (
                list(self.classes._injected_targets(site)) if self.classes.injected_map else []
            )
            extra_targets.extend(self.classes._dynamic_dispatch_targets(site))
            for _, (_, qual, _) in extra_targets:
                for name in _def_names(qual):
                    if name not in seen:
                        seen[name] = set(self.by_name.get(name, ()))
                    if i not in seen[name]:
                        seen[name].add(i)
                        self.by_name.setdefault(name, []).append(i)

    def _ask(self, indexes) -> list[CallEdge]:
        wanted = sorted(set(indexes))
        new = [i for i in wanted if i not in self.done]
        # The first SITE_LIMIT calls asked are answered, cached or not, so what is
        # answered never depends on the cache.
        room = max(0, SITE_LIMIT - len(self.done))
        self.skipped.update(new[room:])
        new = new[:room]
        rest = []
        for i in new:
            site = self.repo.sites[i]
            hit = self.cached.get(self.repo.rel(site.src), {}).get((site.line, site.col))
            if hit is not None:
                self.done[i] = hit
            else:
                rest.append(i)
        if rest:
            try:
                if self.lsp is None and _needs_lsp((self.repo.sites[i] for i in rest), self.repo):
                    rem = (
                        None
                        if self.deadline is None
                        else max(0.0, self.deadline - time.monotonic())
                    )
                    self.lsp = _Lsp(
                        self.exe,
                        self.root,
                        self.python,
                        keep_open=True,
                        budget_s=rem,
                    )
                    self.lsp.start()
                found = _answer(self.lsp, self.repo, [self.repo.sites[i] for i in rest])
            except LangserverError:
                self.failed.update(rest)
                self._stop()
                raise
            except (OSError, ValueError, LookupError, TypeError) as exc:
                self.failed.update(rest)
                self._stop()
                raise _failed(exc) from exc
            self.done.update(zip(rest, found, strict=True))
        for i in wanted:
            if i in self.done and i not in self.extra:
                self.classes = self.classes or _Classes(self.repo)
                site = self.repo.sites[i]
                self.extra[i] = self.classes.overrides(site, self.done[i]) + self.classes.injected(
                    site, self.done[i]
                )
        return [
            e for i in wanted for e in _merge_extra(self.done.get(i, []), self.extra.get(i, []))
        ]

    def _read_cache(self) -> None:
        """Take the cached edges of every file whose own and imported code is unchanged."""
        store = _store(self.root)
        env = _env(self.root, self.exe, self.python) if store else None
        if store is None or env is None:
            return
        tree = _tree(self.root)
        self.saved = (store, env, tree)
        old = _load(store, env)
        if not old:
            return
        clean = _clean(self.root, old, tree)
        for key in ("files", "partial"):
            for rel, edges in old[key].items():
                if rel in clean:
                    table = self.cached.setdefault(rel, {})
                    for e in edges:
                        table.setdefault((e.line, e.col), []).append(e)
                    if key == "files":
                        self.complete.add(rel)

    def _write_cache(self) -> None:
        """Files the cache held whole stay whole; the calls resolved in any other file
        are saved as a part of it."""
        assert self.saved is not None
        store, env, tree = self.saved
        parts: dict[str, list] = {}
        for rel, table in self.cached.items():
            if rel not in self.complete:
                parts[rel] = [list(astuple(e)) for found in table.values() for e in found]
        for i, found in self.done.items():
            rel = self.repo.rel(self.repo.sites[i].src)
            site = self.repo.sites[i]
            if rel not in self.complete and (site.line, site.col) not in self.cached.get(rel, {}):
                parts.setdefault(rel, []).extend(list(astuple(e)) for e in found)
        files = {
            rel: [list(astuple(e)) for found in self.cached[rel].values() for e in found]
            for rel in sorted(self.complete)
        }
        _save(store, {"env": env, "tree": tree, "files": files, "partial": parts})


def _reach(name: str, graph: dict[str, set[str]]) -> set[str]:
    out, todo = {name}, [name]
    while todo:
        for nxt in graph.get(todo.pop(), set()) - out:
            out.add(nxt)
            todo.append(nxt)
    return out


def _failed(exc: Exception) -> LangserverError:
    return LangserverError(f"call resolution failed: {type(exc).__name__}: {exc}")


def _order(e: CallEdge) -> tuple:
    # Stable: a file's edges keep their relative order, so a file's reused edges sort
    # back into the order a fresh run gives.
    return e.file, e.line, e.col, e.callee or "", e.how


def _gave_up(repo: _Repo, locs: list[dict]) -> bool:
    """Pyright found nothing, or only an import statement it could not see through.

    A location on a parameter or variable is a real answer (`cb()` on a parameter must not
    be name-matched to some module-level `cb`), so those do not count.
    """
    for loc in locs:
        src, _ = repo.source_at(_path(loc))
        if src is None or _pos(loc)[0] not in src.import_lines:
            return False
    return True


def _named(repo: _Repo, locs: list[dict], names: set[str]) -> list[dict]:
    """Keep the locations whose declared name is one the call could mean.

    When the callee token has no definition of its own, basedpyright answers with the
    enclosing call's callee instead: on letta, `log_event(a=t.model_dump())` asked at
    `model_dump` gave `log_event`. Checking the name drops those.
    """
    out = []
    for loc in locs:
        src, _ = repo.source_at(_path(loc))
        start, end = loc["range"]["start"], loc["range"]["end"]
        if src is None:
            continue
        lines = src.get_lines()
        if (
            start["line"] != end["line"]
            or not (0 <= start["line"] < len(lines))
            or start["character"] < 0
            or end["character"] < start["character"]
        ):
            continue
        text = lines[start["line"]].encode("utf-16-le")
        name = text[2 * start["character"] : 2 * end["character"]].decode("utf-16-le", "replace")
        if name in names:
            out.append(loc)
    return out


def _path(loc: dict) -> Path:
    raw = Path(unquote(urlparse(loc["uri"]).path))
    return raw if raw.is_symlink() else raw.resolve()


def _follow_aliases(lsp: _Lsp, repo: _Repo, answers: list[list[dict]]) -> list[list[tuple]]:
    """Per site, the targets as (source, in_repo, ("def", qualname, line)).

    Every distinct repo definition counts. Failing those, an `x = y` alias is followed
    with one more definition request at `y` (all of one round go out together), and
    failing that the first library definition is kept. Aliases in libraries are followed
    too: pyjwt's API is `decode = _jwt_global_obj.decode`. An `x = C(...)` instance is
    followed to C and lands on C's __call__ (_called_method).
    """
    targets: list[list[tuple]] = [[] for _ in answers]
    pending = dict(enumerate(answers))
    instances: set[int] = set()  # sites whose callee is an instance: its class's __call__
    for _ in range(ALIAS_HOPS + 1):
        follow: dict[int, tuple[_Source, int, int, str]] = {}
        for i, locs in pending.items():
            local, library, alias = [], [], None
            for loc in locs:
                src, in_repo = repo.source_at(_path(loc))
                entry = src.tokens.get(_pos(loc)) if src else None
                if entry is None:
                    continue
                if entry[0] in ("alias", "instance"):
                    alias = alias or (src, *entry[1:], entry[0] == "instance")
                elif in_repo:
                    if (src, True, entry) not in local:
                        local.append((src, True, entry))
                else:
                    library.append((src, False, entry))
            if local:
                targets[i] = local
            elif alias:
                follow[i] = alias[:4]
                if alias[4]:
                    instances.add(i)
            elif library:
                targets[i] = library[:1]
        if not follow:
            break
        keys = list(follow)
        got = lsp.definitions([(src.path, line, col16) for src, line, col16, _ in follow.values()])
        pending = {}
        for k, locs in zip(keys, got, strict=True):
            src, _, _, name = follow[k]
            pending[k] = _named(repo, locs, repo.known_as(src, name, [name]))
    for i in instances:
        targets[i] = [t for t in map(_called_method, targets[i]) if t is not None]
    return targets


def _called_method(target: tuple) -> tuple | None:
    """The __call__ that calling an instance of this class target runs, named for the
    instance's class: its own, or for a class with a base, the one it may inherit (pyasn1's
    der Decoder takes ber's), at the class's line. None for a function, or a class with no
    base and no __call__ of its own."""
    src, in_repo, (_, qualname, line) = target
    cls = qualname.removesuffix(".__init__")
    if cls not in src.classes:
        return None
    bases, methods = src.classes[cls]
    if "__call__" not in methods and not [b for b in bases if b != ["object"]]:
        return None
    return src, in_repo, ("def", cls + ".__call__", methods.get("__call__", line))


# ---------------------------------------------------------------------------
# Subclass overrides
#
# Pyright answers a method call with the method of the receiver's declared type. When
# that type is a base class, the object at run time is often a subclass whose own method
# runs instead: urllib3's RequestMethods.request calls self.urlopen, which Pyright lands
# on RequestMethods' abstract urlopen, while PoolManager.urlopen is what runs. So a call
# `x.m()` that lands on a method of a repo class C also gets an edge to every override
# of m in C's subclasses in the repo, how="override": an assumption, since whether the
# object is one of them is not known. On `self.m()` or `cls.m()` the object is at least
# the caller's own class, so only overrides below that class count. `super().m()` and
# `C.m(x)` name the method that runs, and a constructor is never dispatched.
#
# basedpyright does answer textDocument/implementation with the overrides (asked at the
# method's definition), but that needs the server on a rescan the cache answers whole,
# and an override can be added in a file the caller never imports, which the per-file
# cache cannot see. So the class tree comes from the parse every scan makes anyway: a
# base is followed through the subclass module's bindings and repo imports (an
# absolute import also by module-name suffix, as a package under src/ is imported), or,
# for a name the module does not bind, as the one repo class with that name. Override
# edges are never cached.
#
# Every override gets its edge. A call with more than crossfile.MAX_TARGETS of them is a
# plugin point (a framework component's build method): rowan2.crossfile still goes back
# from a sink in any one of them to the call, but does not walk into all of their return
# values, and counts that once in bounds_hit.
# ---------------------------------------------------------------------------

_Class = tuple[_Source, str]  # (file, class qualname)


class _Classes:
    """The repo's classes, each with its repo base classes and subclasses."""

    def __init__(self, repo: _Repo):
        self.repo = repo
        self.named: dict[str, list[_Class]] = {}
        for src in repo.files.values():
            for q in src.classes:
                self.named.setdefault(q.rsplit(".", 1)[-1], []).append((src, q))
        self.parents: dict[_Class, list[_Class]] = {}
        self.children: dict[_Class, list[_Class]] = {}
        for src in repo.files.values():
            for q, (bases, _) in src.classes.items():
                for names in bases:
                    base = self._base(src, names)
                    if base is not None and base != (src, q):
                        self.parents.setdefault((src, q), []).append(base)
                        self.children.setdefault(base, []).append((src, q))
        # A typing.Protocol is implemented without being named as a base: every repo class
        # with all of its methods, its own or inherited, may be the object at run time, as
        # crewai's LanceDBStorage and QdrantEdgeStorage implement its StorageBackend. A
        # protocol of one method is left out: a name like `execute` or `parse` alone
        # matches unrelated classes (crewai's UpdateHandler.execute and StepExecutor).
        every = [(src, q) for src in repo.files.values() for q in src.classes]
        protocols = [c for c in every if self._is_protocol(*c)]
        methods = {c: self._methods(c) for c in every if protocols and c not in protocols}
        for proto in protocols:
            wanted = {m for m in proto[0].classes[proto[1]][1] if not m.startswith("__")}
            for cls, have in methods.items() if len(wanted) > 1 else ():
                if wanted <= have and cls not in self.children.get(proto, []):
                    self.children.setdefault(proto, []).append(cls)
        self.injected_map: dict[tuple[_Source, str, str], list[tuple[_Source, tuple]]] = {}
        self._build_injected()

    def _lookup_method(self, cls: _Class, method: str) -> tuple[_Source, tuple] | None:
        for owner_src, owner_q in [cls, *self._closure(cls, self.parents)]:
            line = owner_src.classes[owner_q][1].get(method)
            if line is not None:
                return owner_src, ("def", f"{owner_q}.{method}", line)
        return None

    def _resolve_callable(
        self, caller_src: _Source, dotted: list[str], caller_cls: str | None
    ) -> tuple[_Source, tuple] | None:
        if len(dotted) == 2 and dotted[0] in ("self", "cls") and caller_cls is not None:
            if caller_cls in caller_src.classes:
                return self._lookup_method((caller_src, caller_cls), dotted[1])
            return None
        hit = self.repo.name_match(caller_src, dotted, loose=True)
        if hit is not None:
            target_src, (_, qual, _) = hit
            if qual.endswith(".__init__") or qual in target_src.classes:
                return None  # a class reference is not an instance callable
            return hit
        if len(dotted) >= 2:
            cls = self._base(caller_src, dotted[:-1])
            if cls is not None:
                return self._lookup_method(cls, dotted[-1])
        return None

    def _add_injected(
        self, key: tuple[_Source, str, str], target: tuple[_Source, tuple] | None
    ) -> None:
        if target is None:
            return
        bucket = self.injected_map.setdefault(key, [])
        if target not in bucket and len(bucket) < MAX_TABLE:
            bucket.append(target)

    def _build_injected(self) -> None:
        for src in self.repo.files.values():
            for cls_q, attrs in src.direct_attrs.items():
                for attr, dotteds in attrs.items():
                    key = (src, cls_q, attr)
                    for direct_dotted in dotteds:
                        self._add_injected(key, self._resolve_callable(src, direct_dotted, cls_q))
            for cls_q, attrs in src.injected_params.items():
                for attr, specs in attrs.items():
                    key = (src, cls_q, attr)
                    for _, _, default_dotted in specs:
                        if default_dotted is not None:
                            self._add_injected(
                                key, self._resolve_callable(src, default_dotted, None)
                            )
        for caller_src in self.repo.files.values():
            for callee_dotted, pos_args, kw_args, caller_cls in caller_src.ctor_calls:
                cls = self._base(caller_src, callee_dotted)
                if cls is None:
                    continue
                init_cls = next(
                    (
                        c
                        for c in [cls, *self._closure(cls, self.parents)]
                        if "__init__" in c[0].classes[c[1]][1]
                    ),
                    None,
                )
                if init_cls is None:
                    continue
                init_src, init_q = init_cls
                attrs = init_src.injected_params.get(init_q)
                if not attrs:
                    continue
                for attr, specs in attrs.items():
                    key = (init_src, init_q, attr)
                    for pos_idx, pname, _ in specs:
                        arg_dotted = kw_args.get(pname)
                        if arg_dotted is None and pos_idx is not None and pos_idx < len(pos_args):
                            arg_dotted = pos_args[pos_idx]
                        if arg_dotted is not None:
                            self._add_injected(
                                key, self._resolve_callable(caller_src, arg_dotted, caller_cls)
                            )

    @staticmethod
    def _own_class(site: _Site) -> _Class | None:
        caller = site.caller[len(site.src.module) + 1 :] if site.src.module else site.caller
        own_cls = caller.rpartition(".")[0]
        return (site.src, own_cls) if own_cls in site.src.classes else None

    def _injected_targets(self, site: _Site) -> list[tuple[_Source, tuple]]:
        if not site.dispatch or not site.names or len(site.names) != 2:
            return []
        if site.names[0] != "self":
            return []
        attr = site.names[1]
        own = self._own_class(site)
        if own is None:
            return []
        targets: list[tuple[_Source, tuple]] = []
        for c_src, c_q in [own, *self._closure(own, self.parents)]:
            if attr in c_src.classes[c_q][1]:
                break  # real method shadows injected attrs at or above this class
            for target in self.injected_map.get((c_src, c_q, attr), ()):
                if target not in targets and len(targets) < MAX_TABLE:
                    targets.append(target)
        return targets

    def _dynamic_dispatch_targets(self, site: _Site) -> list[tuple[_Source, tuple]]:
        targets: list[tuple[_Source, tuple]] = []

        def add(t: tuple[_Source, tuple] | None) -> None:
            if t is not None and t not in targets and len(targets) < MAX_TABLE:
                targets.append(t)

        own = self._own_class(site)

        # Instance/class attribute dispatch tables: self.commands[name](...)
        if site.table and len(site.table) == 2 and site.table[0] in ("self", "cls") and own:
            attr = site.table[1]
            for c_src, c_q in [own, *self._closure(own, self.parents)]:
                for val in c_src.instance_tables.get(c_q, {}).get(attr, ()):
                    add(self._resolve_callable(c_src, val, c_q))

        # Dynamic getattr(obj, name)(...) or fn = getattr(obj, name); fn(...)
        if site.getattr_obj is not None:
            obj_dotted, static_attr = site.getattr_obj
            obj_cls: _Class | None = None
            if obj_dotted in (["self"], ["cls"]):
                obj_cls = own
            elif len(obj_dotted) == 1 and site.getattr_class is not None:
                obj_cls = self._base(site.src, site.getattr_class)
            else:
                obj_cls = self._base(site.src, obj_dotted)
            if obj_cls is not None:
                if static_attr is not None:
                    add(self._lookup_method(obj_cls, static_attr))
                else:
                    seen_methods: set[str] = set()
                    for c_src, c_q in [obj_cls, *self._closure(obj_cls, self.parents)]:
                        for mname, mline in c_src.classes[c_q][1].items():
                            if mname.startswith("_") or mname in seen_methods:
                                continue
                            seen_methods.add(mname)
                            add((c_src, ("def", f"{c_q}.{mname}", mline)))
        return targets

    def injected(self, site: _Site, edges: list[CallEdge]) -> list[CallEdge]:
        """Dispatch edges for `self.<attr>(...)` stored from constructor arguments,
        instance/class dispatch tables, and `getattr(obj, name)(...)` calls."""
        if not edges:
            return []
        targets: list[tuple[_Source, tuple]] = []
        for t in (*self._injected_targets(site), *self._dynamic_dispatch_targets(site)):
            if t not in targets and len(targets) < MAX_TABLE:
                targets.append(t)
        if not targets:
            return []
        at = (site.caller, self.repo.rel(site.src), site.line, site.col)
        return [
            CallEdge(*at, _qualify(t_src.module, qual), self.repo.rel(t_src), ln, "dispatch")
            for t_src, (_, qual, ln) in targets
        ]

    def _is_protocol(self, src: _Source, q: str) -> bool:
        for names in src.classes[q][0]:
            if names[-1] != "Protocol":
                continue
            if names[:-1] in (["typing"], ["typing_extensions"]):
                return True
            bound = src.bindings.get("Protocol", []) if len(names) == 1 else []
            if any(b[0] == "import" and b[1] in ("typing", "typing_extensions") for b in bound):
                return True
        return False

    def _methods(self, cls: _Class) -> set[str]:
        """A class's method names, its own and its repo base classes'."""
        out: set[str] = set()
        for src, q in [cls, *self._closure(cls, self.parents)]:
            out |= src.classes[q][1].keys()
        return out

    def _base(self, src: _Source, names: list[str]) -> _Class | None:
        hit = self.repo.name_match(src, names, loose=True)
        if hit is not None:
            owner, (_, q, _) = hit
            q = q if q in owner.classes else q.removesuffix(".__init__")
            return (owner, q) if q in owner.classes else None
        if names[0] in src.bindings:  # an import from outside the repo
            return None
        found = self.named.get(names[-1], [])
        return found[0] if len(found) == 1 else None

    def _closure(self, start: _Class, links: dict[_Class, list[_Class]]) -> list[_Class]:
        out, seen, todo = [], {start}, [start]
        while todo:
            for nxt in links.get(todo.pop(), []):
                if nxt not in seen:
                    seen.add(nxt)
                    out.append(nxt)
                    todo.append(nxt)
        return out

    def overrides(self, site: _Site, edges: list[CallEdge]) -> list[CallEdge]:
        """The override edges of one call's edges."""
        if not site.dispatch:
            return []
        names = site.names or []
        if len(names) >= 2 and names[-2] in self.named:  # `C.m(x)` names the method
            return []
        have = {(e.callee_file, e.callee) for e in edges}
        out = []
        for e in edges:
            owner = self.repo.files.get(self.repo.root / e.callee_file) if e.callee_file else None
            if owner is None or not e.callee:
                continue
            qual = e.callee[len(owner.module) + 1 :] if owner.module else e.callee
            cls, _, method = qual.rpartition(".")
            if method == "__init__" or cls not in owner.classes:
                continue
            root = (owner, cls)
            if len(names) == 2 and names[0] in ("self", "cls"):
                caller = site.caller[len(site.src.module) + 1 :] if site.src.module else site.caller
                own = (site.src, caller.rpartition(".")[0])
                if own[1] in site.src.classes and (
                    own == root or root in self._closure(own, self.parents)
                ):
                    root = own
            for src, q in self._closure(root, self.children):
                line = src.classes[q][1].get(method)
                callee = _qualify(src.module, f"{q}.{method}")
                if line is not None and (self.repo.rel(src), callee) not in have:
                    have.add((self.repo.rel(src), callee))
                    at = (e.caller, e.file, e.line, e.col)
                    out.append(CallEdge(*at, callee, self.repo.rel(src), line, "override"))
        return out


def _merge_extra(done_edges: list[CallEdge], extra_edges: list[CallEdge]) -> list[CallEdge]:
    if any(e.how == "dispatch" for e in extra_edges):
        return [e for e in done_edges if e.how != "unresolved"] + extra_edges
    return done_edges + extra_edges


def _with_overrides(repo: _Repo, edges: list[CallEdge]) -> list[CallEdge]:
    """Every call's edges plus its override and injected callable edges, for a whole-repo run."""
    classes = _Classes(repo)
    sites: dict[tuple, _Site] = {}
    for s in repo.sites:
        key = (repo.rel(s.src), s.line, s.col)
        if key not in sites or (s.getattr_obj is not None or s.table is not None):
            sites[key] = s
    by_site: dict[tuple, list[CallEdge]] = {}
    for e in edges:
        by_site.setdefault((e.file, e.line, e.col), []).append(e)
    out: list[CallEdge] = []
    for at, found in by_site.items():
        if at in sites:
            site = sites[at]
            extra = classes.overrides(site, found) + classes.injected(site, found)
            out.extend(_merge_extra(found, extra))
        else:
            out.extend(found)
    return sorted(out, key=_order)


# ---------------------------------------------------------------------------
# Cache
#
# A call edge depends on its own file, on every repo module that file's names can resolve
# through (imports, base classes, attribute types: all reached by imports), and on things
# outside the repo: basedpyright, the interpreter and its installed packages, the analysis
# settings, the repo's Pyright config, and this module's own code. The outside things form
# the cache's `env`; any change there is a full miss. Inside the repo, every .py and .pyi
# file is hashed. With nothing changed, the cached edges are returned and no server starts.
# Otherwise a file's cached edges are reused only when the file and everything it imports,
# transitively, is unchanged, and the rest are asked again.
#
# Pyright resolves an import by looking under a search root (the repo root, `src`, a
# configured extra path, a .pth entry, the importing file's own directory), so a repo file
# it reaches as module `a.b` has a root-relative dotted path ending in `a.b`. Matching
# imports to every file with such a path over-approximates Pyright's own resolution, so no
# real dependency is missed. Not covered: files under a symlinked directory or a
# dot-directory that a Pyright config names as an extra search path.
# ---------------------------------------------------------------------------

CACHE_FORMAT = 3  # 2: aliases followed in libraries, instances to __call__; 3: registered tables
CONFIG_FILES = ("pyproject.toml", "pyrightconfig.json")  # where basedpyright reads settings
LIBRARY_FILES = (".py", ".pyi", ".pth", "py.typed")
HOWS = ("type-resolved", "name-match", "dispatch", "unresolved")
RESOLVER = opengrep._source_hash(Path(__file__))  # the code running now
# Run in the project's interpreter, as basedpyright runs it, to learn its search paths.
# The cwd entry goes before json is imported, so a json.py in the repo is never loaded.
PROBE = (
    "import sys; sys.path[:] = [p for p in sys.path if p]; import json; "
    "print(json.dumps([sys.version, sys.prefix, sys.path]))"
)


_cache_dir = opengrep._cache_dir


def _cached(root: Path, python: Path | None, repo: _Repo) -> list[CallEdge]:
    exe = find_langserver()
    store = _store(root)
    try:
        env = _env(root, exe, python) if store else None
        tree = _tree(root) if env else {}
    except OSError:  # an unreadable library or config file: run without the cache
        env = None
    if store is None or env is None:
        return _resolve(root, python, repo)
    indexed = opengrep.discover(root, {"python"})[1]
    old = _load(store, env)
    if old and old["tree"] == tree and old["files"].keys() == set(indexed):
        return sorted((e for rel in indexed for e in old["files"][rel]), key=_order)
    edges = _resolve(root, python, repo, _reusable(root, old, tree, indexed) if old else None)
    files: dict[str, list] = {rel: [] for rel in indexed}
    for e in edges:
        files.setdefault(e.file, []).append(list(astuple(e)))
    _save(store, {"env": env, "tree": tree, "files": files})
    return edges


def _store(root: Path) -> Path | None:
    """The cache file for root, or None when the cache directory would be inside root."""
    try:
        cache = _cache_dir().resolve()
    except (OSError, RuntimeError):  # RuntimeError: no home directory
        return None
    if cache.is_relative_to(root):
        return None
    return cache / f"calls-{hashlib.sha256(str(root).encode()).hexdigest()[:32]}.json"


def _env(root: Path, exe: Path, python: Path | None) -> dict | None:
    """Everything outside the repo that edges depend on, or None when it cannot be known."""
    pyright = _pyright_version(exe)
    if pyright is None:
        return None
    interpreter = python or Path(sys.executable)
    try:
        # The project's interpreter, list-form argv, no shell; basedpyright runs it too.
        proc = subprocess.run(  # noqa: S603
            [str(interpreter), "-c", PROBE], cwd=root, capture_output=True, text=True, timeout=60
        )
        version, prefix, paths = json.loads(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        return None
    if proc.returncode or not isinstance(paths, list):
        return None
    if not all(isinstance(p, str) for p in [version, prefix, *paths]):
        return None
    config = {}
    for name in CONFIG_FILES:
        path = root / name
        config[name] = _sha256(path) if opengrep.regular_file(path, root) else None
    return {
        "format": CACHE_FORMAT,
        "resolver": RESOLVER,
        "langserver": [str(exe), pyright],
        "python": [str(interpreter), version, prefix, paths, _libraries(root, paths)],
        "analysis": ANALYSIS,
        "config": config,
    }


def _pyright_version(exe: Path) -> str | None:
    """basedpyright's dist-info name, found next to the langserver script, or None."""
    for bin_dir in {exe.parent, exe.resolve().parent}:
        prefix = bin_dir.parent
        found = sorted(
            p.name
            for pattern in ("lib/python*/site-packages", "Lib/site-packages")
            for p in prefix.glob(f"{pattern}/basedpyright-*.dist-info")
        )
        if found:
            return " ".join(found)
    return None


def _libraries(root: Path, paths: list[str]) -> str:
    """Size and mtime of every Python file on the interpreter's search path."""
    h = hashlib.sha256()
    for entry in paths:
        top = Path(entry)
        if top == root:  # the repo itself, hashed by content in the tree
            continue
        if top.is_file():  # a zip
            st = top.stat()
            h.update(f"{top}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
        for dirpath, dirnames, filenames in os.walk(top):
            dirnames[:] = sorted(d for d in dirnames if not _unimportable(Path(dirpath), d))
            for name in sorted(filenames):
                if name.endswith(LIBRARY_FILES):
                    path = os.path.join(dirpath, name)
                    try:
                        st = os.stat(path)
                    except OSError:  # a broken symlink
                        continue
                    h.update(f"{path}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
    return h.hexdigest()


def _tree(root: Path) -> dict[str, str]:
    """sha256 of every .py and .pyi file Pyright could import from the repo, by
    repo-relative POSIX path. A symlink, device or FIFO is never read (/dev/zero would
    never end), so it is left out, as discover() leaves it out of the scan."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not _unimportable(Path(dirpath), d)]
        here = Path(dirpath)
        for name in filenames:
            if name.endswith((".py", ".pyi")):
                path = here / name
                if not opengrep.regular_file(path):
                    continue
                try:
                    out[path.relative_to(root).as_posix()] = _sha256(path)
                except OSError:  # unreadable
                    continue
    return dict(sorted(out.items()))


def _unimportable(parent: Path, name: str) -> bool:
    """No import can pass through a dot-directory or bytecode cache, and a virtualenv's
    packages are reached only as the interpreter's own search path."""
    # os.path.exists: Path.exists raises on a directory it may not search
    return (
        name.startswith(".")
        or name == "__pycache__"
        or os.path.exists(parent / name / "pyvenv.cfg")
    )


def _sha256(path: Path) -> str:
    # In chunks: a file of any size is never held whole.
    return hash_inputs([(path.name, path)])


def _load(store: Path, env: dict) -> dict | None:
    """The cache, checked for shape: {"tree": {rel: sha}, "files": {rel: [CallEdge]},
    "partial": {rel: [CallEdge]}}, where a file in "partial" has only some of its calls
    (rowan2.resolve_py.Resolver). Unreadable, malformed or for another env: None."""
    try:
        data = json.loads(store.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("env") != env:
        return None
    tree, files, partial = data.get("tree"), data.get("files"), data.get("partial", {})
    if not all(isinstance(x, dict) for x in (tree, files, partial)):
        return None
    for rel, sha in tree.items():
        parts = rel.split("/")
        if not isinstance(sha, str) or rel.startswith("/") or ".." in parts or "" in parts:
            return None
    out: dict[str, list[CallEdge]] = {}
    parts: dict[str, list[CallEdge]] = {}
    sections = [(files, out), (partial, parts)]
    for rel, rows, into in [(r, rows, into) for raw, into in sections for r, rows in raw.items()]:
        if rel not in tree or not isinstance(rows, list):
            return None
        into[rel] = []
        for row in rows:
            if not (isinstance(row, list) and len(row) == 8):
                return None
            caller, file, line, col, callee, callee_file, callee_line, how = row
            if not (
                isinstance(caller, str)
                and file == rel
                and type(line) is int
                and type(col) is int
                and (callee is None or isinstance(callee, str))
                and (callee_file is None or callee_file in tree)
                and (callee_line is None or type(callee_line) is int)
                and how in HOWS
            ):
                return None
            into[rel].append(CallEdge(*row))
    return {"tree": tree, "files": out, "partial": parts}


def _save(store: Path, data: dict) -> None:
    """Write atomically; a cache that cannot be written is skipped, not an error."""
    opengrep._write_cache(store, json.dumps(data, separators=(",", ":")))


def _reusable(
    root: Path, old: dict, tree: dict[str, str], indexed: list[str]
) -> dict[str, list[CallEdge]]:
    """Cached edges of the files that neither changed nor import, transitively, a file
    that was added, removed or changed."""
    clean = _clean(root, old, tree)
    return {p: old["files"][p] for p in indexed if p in old["files"] and p in clean}


def _clean(root: Path, old: dict, tree: dict[str, str]) -> set[str]:
    """The files in tree that neither changed nor import, transitively, a file that was
    added, removed or changed."""
    before: dict[str, str] = old["tree"]
    paths = before.keys() | tree.keys()
    changed = {p for p in paths if before.get(p) != tree.get(p)}
    if not changed:  # an unparsable file's imports are unknown, but nothing they reach changed
        return set(tree)
    # Every dotted suffix of a file's module name, and of its package's, maps to the file.
    as_module: dict[str, set[str]] = {}
    as_child: dict[str, set[str]] = {}
    for p in paths:
        parts = _graph_name(_module_name(Path(p))).split(".")
        for i in range(len(parts)):
            as_module.setdefault(".".join(parts[i:]), set()).add(p)
            if i < len(parts) - 1:
                as_child.setdefault(".".join(parts[i:-1]), set()).add(p)
    # A changed file's registering decorator may fill a dispatch table in the module the
    # decorator comes from, which does not import it: that module's calls change too.
    for p in changed & tree.keys():
        for module in _decorator_modules(root, p):
            changed |= as_module.get(_graph_name(module), set())
    users: dict[str, set[str]] = {}  # file -> unchanged files that depend on it
    for p in tree.keys() - changed:
        imported = _imports(root, p)
        if imported is None:  # unparsable, so its imports are unknown
            changed.add(p)
            continue
        names, packages = imported
        cached = old["files"].get(p, []) + old["partial"].get(p, [])
        deps = {e.callee_file for e in cached if e.callee_file}
        for name in names:
            deps |= as_module.get(_graph_name(name), set())
        for name in packages:
            deps |= as_child.get(_graph_name(name), set())
        for d in deps:
            users.setdefault(d, set()).add(p)
    dirty, todo = set(changed), list(changed)
    while todo:
        for user in users.get(todo.pop(), ()):
            if user not in dirty:
                dirty.add(user)
                todo.append(user)
    return tree.keys() - dirty


def _graph_name(module: str) -> str:
    """`foo-stubs.x` is how Pyright finds stubs for `foo.x`."""
    return ".".join(part.removesuffix("-stubs") for part in module.split("."))


def _imports(root: Path, rel: str) -> tuple[set[str], set[str]] | None:
    """(every module an import in the file may load, every imported name that may be a
    package whose submodules it can reach) from imports at any depth, or None if the
    file does not parse. Both over-approximate what Pyright follows."""
    path = Path(rel)
    data = opengrep.read_source(root / path, root)
    src = _Source(root / path, _module_name(path), path.stem == "__init__", data)
    if src.tree is None:
        return None
    names: set[str] = set()
    packages: set[str] = set()
    for node in ast.walk(src.tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names |= _prefixes(a.name)
                packages.add(a.name)
        elif isinstance(node, ast.ImportFrom):
            base = src._import_base(node)
            names |= _prefixes(base)
            for a in node.names:
                full = base if a.name == "*" else f"{base}.{a.name}" if base else a.name
                names.add(full)
                packages.add(full)
    return names, packages


def _decorator_modules(root: Path, rel: str) -> set[str]:
    """The modules the file's module-level decorators are imported from."""
    path = Path(rel)
    data = opengrep.read_source(root / path, root)
    src = _Source(root / path, _module_name(path), path.stem == "__init__", data)
    out = set()
    for decorators, _ in src.decorated:
        for names in decorators:
            for b in src.bindings.get(names[0], []):
                if b[0] == "module":  # `@worker.handles` after `import worker`
                    out.add(b[1])
                elif b[0] == "import":
                    # `@handles`, or `@worker.handles` after `from pkg import worker`
                    out.add(b[1] if len(names) == 1 else f"{b[1]}.{b[2]}")
    return out


def _prefixes(dotted: str) -> set[str]:
    """`a.b.c` -> {a, a.b, a.b.c}: importing a submodule loads every package above it."""
    parts = dotted.split(".") if dotted else []
    return {".".join(parts[: i + 1]) for i in range(len(parts))}
