"""How an attacker reaches a finding's source, attached for validators.

A validator such as ai-red (`ai-redteam validate`) proves a finding by sending a
payload where the finding's input comes in. Rowan already knows where that is, so it
says so instead of leaving each validator to guess from source: for an http_input
finding inside a Flask, FastAPI or Django route, one Entry per place the route is
mounted, with the full path (rowan2.authz.py_routes resolves blueprint and router
prefixes, imports and nesting), the methods, and the request field the flow takes its
value from.

The field is only what the flow shows: a direct read on the source line
(`request.form["q"]`, `request.args.get("q")`), a read of a body bound to a variable
on one of the flow's own later lines (`data = request.get_json()` then
`data.get("q")`), or the FastAPI handler parameter that is the source. Nothing is
guessed from other reads: another field may feed another sink. When none is shown,
the field is None and the location what the source line says (json for get_json).
A FastAPI parameter typed as a model (any class but a scalar or an Enum) is the JSON body,
and its field the model attribute the flow reads (`raw.code` gives `code`).

For a tool_param finding inside an MCP tool, one Entry with the tool name the server
serves: a `@x.tool(name=...)` function with `x = FastMCP(...)`, or the branch of a low-level
`@x.call_tool()` dispatcher (`if name == X` or `case X`) whose X is a string literal, a
module constant or a class attribute of the same file. An unresolved X gets no entry.

A tool_param finding's source is also moved to the tool's parameter: opengrep matches the
parameter's name anywhere in the function, so the reported source can be a use (often on
the sink line), and a validator finds the tool by its parameter. The use stays as the
next step; the finding id, built from the sink, does not change.
"""

from __future__ import annotations

import ast
import functools
from pathlib import Path

from rowan2 import authz, opengrep
from rowan2.schema import Entry, Finding, FlowStep, SourceKind, StepKind

# Attributes of a request object and where in the request each one reads.
REQUEST_PARTS = {
    "form": "form",
    "values": "form",
    "args": "query",
    "json": "json",
    "GET": "query",  # Django
    "POST": "form",
}
# FastAPI parameter markers and where each one reads.
FASTAPI_PARTS = {
    "Query": "query",
    "Path": "path",
    "Header": "header",
    "Cookie": "cookie",
    "Body": "json",
    "Form": "form",
    "File": "form",
}


def attach(root: Path, findings: list[Finding]) -> list[Finding]:
    """The findings, each http_input one inside a route and each tool_param one inside
    an MCP tool given its entries."""
    kinds = {f.source_kind for f in findings}
    if not kinds & {SourceKind.http_input, SourceKind.tool_param}:
        return findings
    mounts: dict[tuple[str, int], list[tuple[str, str, str]]] = {}
    for rel, line, kind, method, path in authz.py_routes(root):
        mounts.setdefault((rel, line), []).append((kind, method, path))
    trees: dict[str, ast.Module | None] = {}
    py_files = functools.cache(lambda: opengrep.sources(root, {"python"}))
    out = []
    for f in findings:
        if f.source_kind == SourceKind.tool_param:
            source = f.flow[0]
            tree = _tree(root, trees, source.file)
            # The entry first: a dispatcher's branch is the one holding the use.
            tool = _mcp_tool(tree, source.line, source.snippet.strip())
            update = {"flow": _at_parameter(tree, f.flow)}
            if tool:
                update["entries"] = [tool]
            out.append(f.model_copy(update=update))
            continue
        found = (
            _handler(root, trees, mounts, f.flow[0])
            if f.source_kind == SourceKind.http_input
            else None
        )
        if found is None:
            out.append(f)
            continue
        fn, routes = found
        entries = set()
        for kind, method, path in routes:
            field, location = _field(root, trees, py_files, fn, f.flow, kind, path)
            methods = tuple(m for m in method.split("/") if m and m != "ANY")
            entries.add((kind, methods, path, field, location))
        made = [
            Entry(kind="http", framework=k, methods=list(m), path=p, field=fld, location=loc)
            for k, m, p, fld, loc in sorted(
                entries, key=lambda e: (e[2], e[1], e[0], e[3] or "", e[4] or "")
            )
        ]
        out.append(f.model_copy(update={"entries": made}))
    return out


def _handler(root: Path, trees: dict, mounts: dict, source: FlowStep):
    """(handler function, its mounts) for the innermost route handler whose body or
    signature holds the source line, else None."""
    tree = _tree(root, trees, source.file)
    if tree is None:
        return None
    best = None
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if (source.file, node.lineno) not in mounts:
            continue
        if node.lineno <= source.line <= (node.end_lineno or node.lineno):
            if best is None or node.lineno > best.lineno:
                best = node
    return None if best is None else (best, mounts[(source.file, best.lineno)])


def _field(
    root: Path, trees: dict, py_files, fn, flow: list[FlowStep], kind: str, path: str
) -> tuple[str | None, str | None]:
    """(field, location) the flow takes its value from, either None when not shown."""
    source = flow[0]
    if kind == "fastapi":
        return _fastapi_param(
            fn,
            source.snippet.strip(),
            path,
            lambda ann: _is_model(root, trees, py_files, source.file, ann),
            {s.line for s in flow if s.file == source.file},
        )
    line_nodes = [n for n in ast.walk(fn) if getattr(n, "lineno", None) == source.line]
    for node in line_nodes:
        read = _request_read(node)
        if read:
            return read
    for node in line_nodes:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            value = node.value.values[0] if isinstance(node.value, ast.BoolOp) else node.value
            location = _request_part(value)
            if location:
                later = {s.line for s in flow[1:] if s.file == source.file and s.line > source.line}
                field = _first_read_on(fn, node.targets[0].id, later)
                return field, location
    for node in line_nodes:
        location = _request_part(node)
        if location:
            return None, location
    return None, None


def _request_read(node) -> tuple[str, str] | None:
    """(key, location) for `request.form["k"]` or `request.args.get("k")`."""
    if isinstance(node, ast.Subscript):
        holder, key = node.value, node.slice
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and node.args
    ):
        holder, key = node.func.value, node.args[0]
    else:
        return None
    location = _request_part(holder)
    if location and isinstance(key, ast.Constant) and isinstance(key.value, str):
        return key.value, location
    return None


def _request_part(node) -> str | None:
    """Where `request.<part>` or `request.get_json(...)` reads, else None."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get_json"
    ):
        node = node.func.value
        return "json" if isinstance(node, ast.Name) and node.id == "request" else None
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "request"
    ):
        return REQUEST_PARTS.get(node.attr)
    return None


def _first_read_on(fn, var: str, lines: set[int]) -> str | None:
    """The first `var["k"]` / `var.get("k")` key on one of the given lines."""
    reads = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Subscript):
            holder, key = node.value, node.slice
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
        ):
            holder, key = node.func.value, node.args[0]
        else:
            continue
        if (
            isinstance(holder, ast.Name)
            and holder.id == var
            and isinstance(key, ast.Constant)
            and isinstance(key.value, str)
            and node.lineno in lines
        ):
            reads.append((node.lineno, node.col_offset, key.value))
    return min(reads)[2] if reads else None


def _fastapi_param(
    fn, name: str, path: str, is_model, lines: set[int]
) -> tuple[str | None, str | None]:
    """(field, location) for the handler parameter that is the source: the parameter
    itself, or for a model-typed one the model field the flow reads on its lines."""
    args = fn.args
    params = args.posonlyargs + args.args + args.kwonlyargs
    defaults = (
        dict(zip([a.arg for a in params][-len(args.defaults) :], args.defaults, strict=True))
        if args.defaults
        else {}
    )
    defaults.update(
        {a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=True) if d is not None}
    )
    for a in params:
        if a.arg != name:
            continue
        if "{" + name + "}" in path or "{" + name + ":" in path:
            return name, "path"
        for marker in (*_markers(a.annotation), *_markers(defaults.get(name))):
            if marker in FASTAPI_PARTS:
                return name, FASTAPI_PARTS[marker]
        if {_name(n) for n in ast.walk(a.annotation or ast.Pass())} & REQUEST_OBJECTS:
            return None, None  # the whole request: which part the flow reads is not shown here
        if is_model(a.annotation):
            # FastAPI reads a model-typed parameter as the whole JSON body: its keys are the
            # model's fields, so the field is the `name.attr` the flow reads (else unknown).
            reads = [
                (n.lineno, n.col_offset, n.attr)
                for n in ast.walk(fn)
                if isinstance(n, ast.Attribute)
                and isinstance(n.value, ast.Name)
                and n.value.id == name
                and n.lineno in lines
            ]
            return (min(reads)[2] if reads else None), "json"
        return name, "query"  # FastAPI's default for a plain scalar parameter
    return None, None


# Annotations FastAPI reads from the query (with Enum classes), and the wrappers around them.
SCALARS = {
    "str",
    "int",
    "float",
    "bool",
    "bytes",
    "UUID",
    "date",
    "datetime",
    "time",
    "timedelta",
    "Decimal",
}
WRAPPERS = {"Optional", "Union", "Annotated", "None", "list", "List", "Any", "Literal"}
ENUM_BASES = {"Enum", "StrEnum", "IntEnum", "Flag", "IntFlag"}
REQUEST_OBJECTS = {"Request", "WebSocket", "HTTPConnection"}


def _is_model(root: Path, trees: dict, py_files, file: str, annotation) -> bool:
    """Whether a parameter annotation names a class FastAPI reads from the body: any class
    that is not a scalar or an Enum (a Pydantic model or a dataclass, else FastAPI refuses it)."""
    if annotation is None:
        return False
    for node in ast.walk(annotation):
        if isinstance(node, ast.Subscript) and _name(node.value) == "Annotated":
            return _is_model(
                root, trees, py_files, file, getattr(node.slice, "elts", [node.slice])[0]
            )
    names = {_name(n) for n in ast.walk(annotation) if isinstance(n, ast.Name | ast.Attribute)}
    classes = {n for n in names if n and n not in SCALARS | WRAPPERS}
    return any(not _is_enum(root, trees, py_files, file, c) for c in classes)


def _name(node) -> str:
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def _is_enum(root: Path, trees: dict, py_files, file: str, cls: str) -> bool:
    """Whether class `cls`, defined in `file` or imported there from a module under root,
    has an Enum base."""
    for tree in (_tree(root, trees, file), *_import_trees(root, trees, py_files, file, cls)):
        for node in getattr(tree, "body", []):
            if isinstance(node, ast.ClassDef) and node.name == cls:
                return any(_name(b) in ENUM_BASES for b in node.bases)
    return False


def _import_trees(root: Path, trees: dict, py_files, file: str, cls: str):
    """Trees of the files under root that `from module import cls` in `file` may name."""
    tree = _tree(root, trees, file)
    for node in getattr(tree, "body", []):
        if (
            isinstance(node, ast.ImportFrom)
            and node.module
            and any(a.name == cls for a in node.names)
        ):
            tail = node.module.replace(".", "/")
            for rel in py_files():
                if ("/" + rel).endswith((f"/{tail}.py", f"/{tail}/__init__.py")):
                    yield _tree(root, trees, rel)


def _tree(root: Path, trees: dict, rel: str):
    """Parsed file under root, cached; None when unreadable."""
    tree = trees.get(rel, 0)
    if tree == 0:
        data = opengrep.read_source(root / rel, root)  # bounded, no symlinks
        tree = opengrep.parse_python(data) if data is not None else None
        trees[rel] = tree
    return tree


def _markers(node) -> list[str]:
    """Names of the calls in an annotation or default: Header in `Annotated[str, Header()]`."""
    if node is None:
        return []
    names = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            func = sub.func
            names.append(func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", ""))
    return names


def _mcp_tool(tree, line: int, snippet: str) -> Entry | None:
    """The MCP tool whose argument the source line reads, as the server serves it: a
    FastMCP `@x.tool(name=...)` function, or a branch of a low-level `@x.call_tool()`
    dispatcher (`if name == X:` or `case X:`) whose X resolves to a string."""
    fn = None
    for node in ast.walk(tree) if tree is not None else []:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and (
            node.lineno <= line <= (node.end_lineno or node.lineno)
        ):
            if fn is None or node.lineno > fn.lineno:
                fn = node
    if fn is None:
        return None
    params = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    for deco in fn.decorator_list:
        call = deco if isinstance(deco, ast.Call) else None
        attr = _name(call.func if call else deco)
        target = call.func if call else deco
        receiver = target.value if isinstance(target, ast.Attribute) and attr == "tool" else None
        if isinstance(receiver, ast.Name) and receiver.id in _fastmcp_names(tree):
            named = [k.value for k in (call.keywords if call else []) if k.arg == "name"]
            name = named[0].value if named and isinstance(named[0], ast.Constant) else fn.name
            args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
            field = snippet if any(a.arg == snippet for a in args) else None
            return Entry(
                kind="mcp", framework="fastmcp", tool=name, field=field, location="arguments"
            )
        if attr == "call_tool" and len(params) >= 2:
            name = _branch_tool(tree, fn, params[0], line)
            if name is None:
                return None
            field = _arg_read(fn, params[1], line)
            return Entry(kind="mcp", framework="mcp", tool=name, field=field, location="arguments")
    return None


def _at_parameter(tree, flow: list[FlowStep]) -> list[FlowStep]:
    """The flow with its source on the tool's parameter. A tool_param source matches the
    parameter's name anywhere in the function (a use, often on the sink line); the
    innermost function around it with a parameter of that name holds the parameter. The
    use stays as the next step. Unchanged when the source is already the parameter."""
    source = flow[0]
    name = source.snippet.strip()
    fn = None
    for node in ast.walk(tree) if tree is not None else []:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and (
            node.lineno <= source.line <= (node.end_lineno or node.lineno)
        ):
            if fn is None or node.lineno > fn.lineno:
                fn = node
    if fn is None:
        return flow
    a = fn.args
    param = next((p for p in [*a.posonlyargs, *a.args, *a.kwonlyargs] if p.arg == name), None)
    if param is None or param.lineno == source.line:
        return flow
    moved = FlowStep(
        file=source.file,
        line=param.lineno,
        column=param.col_offset + 1,
        snippet=name,
        kind=StepKind.source,
        note="the tool's parameter",
    )
    return [moved, source.model_copy(update={"kind": StepKind.propagate}), *flow[1:]]


def _fastmcp_names(tree) -> set[str]:
    """Module-level names bound to a FastMCP server: `mcp = FastMCP("name")`."""
    return {
        t.id
        for node in tree.body
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and _name(node.value.func) == "FastMCP"
        for t in node.targets
        if isinstance(t, ast.Name)
    }


def _branch_tool(tree, fn, name_var: str, line: int) -> str | None:
    """The tool name of the innermost `if name == X` / `case X` branch holding the line."""
    branches = []  # (line, the X the branch compares the tool name to)
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and _spans(node.body, line):
            test = node.test
            if (
                isinstance(test, ast.Compare)
                and isinstance(test.left, ast.Name)
                and test.left.id == name_var
                and len(test.ops) == 1
                and isinstance(test.ops[0], ast.Eq)
            ):
                branches.append((node.lineno, test.comparators[0]))
        elif isinstance(node, ast.Match) and _name(node.subject) == name_var:
            for case in node.cases:
                if _spans(case.body, line) and isinstance(case.pattern, ast.MatchValue):
                    branches.append((case.pattern.lineno, case.pattern.value))
    if not branches:
        return None
    return _string_value(tree, max(branches, key=lambda b: b[0])[1])


def _spans(body: list, line: int) -> bool:
    return bool(body) and body[0].lineno <= line <= (body[-1].end_lineno or body[-1].lineno)


def _string_value(tree, node) -> str | None:
    """A string literal, a module-level `NAME = "..."`, or a class attribute `C.ATTR = "..."`
    of the same file; None otherwise."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        owner, attr = tree.body, node.id
    elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        classes = [c for c in tree.body if isinstance(c, ast.ClassDef) and c.name == node.value.id]
        if not classes:
            return None
        owner, attr = classes[0].body, node.attr
    else:
        return None
    for stmt in owner:
        if (
            isinstance(stmt, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == attr for t in stmt.targets)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            return stmt.value.value
    return None


def _arg_read(fn, args_var: str, line: int) -> str | None:
    """The key of `args_var["k"]` / `args_var.get("k")` on the line."""
    return _first_read_on(fn, args_var, {line})
