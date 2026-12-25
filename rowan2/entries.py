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
import re
import time
from pathlib import Path

from rowan2 import authz, opengrep, stores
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


def attach(root: Path, findings: list[Finding], deadline: float | None = None) -> list[Finding]:
    """The findings, each http_input one inside a route (with required_fields for
    FastAPI body models) and each tool_param one inside an MCP or in-process agent tool
    given its entries. Returns findings unchanged if `deadline` is reached."""
    kinds = {f.source_kind for f in findings}
    if not kinds & {SourceKind.http_input, SourceKind.tool_param}:
        return findings
    if deadline is not None and time.monotonic() >= deadline:
        return findings
    mounts: dict[tuple[str, int], list[tuple[str, str, str]]] = {}
    for rel, line, kind, method, path in authz.py_routes(root, deadline=deadline):
        mounts.setdefault((rel, line), []).append((kind, method, path))
    trees: dict[str, ast.Module | None] = {}
    py_files = functools.cache(lambda: opengrep.sources(root, {"python"}))
    file_index = functools.cache(lambda: _build_file_index(py_files()))
    has_py_tool = any(
        f.source_kind == SourceKind.tool_param and f.flow[0].file.endswith(".py") for f in findings
    )
    mcp_map = _mcp_registrations(root, py_files(), trees) if has_py_tool else {}
    out = []
    for idx, f in enumerate(findings):
        if deadline is not None and time.monotonic() >= deadline:
            out.extend(findings[idx:])
            break
        if f.source_kind == SourceKind.tool_param:
            source = f.flow[0]
            tree = _tree(root, trees, source.file)
            fn = _enclosing_fn(tree, source.line)
            # The entry first: a dispatcher's branch is the one holding the use.
            tool = _mcp_tool(
                tree, fn, source.file, source.line, source.snippet.strip(), mcp_map
            ) or (_agent_tool(tree, fn, source.snippet.strip()))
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
            field, location, required = _field(root, trees, file_index, fn, f.flow, kind, path)
            methods = tuple(m for m in method.split("/") if m and m != "ANY")
            req_key = tuple(sorted(required.items()))
            entries.add((kind, methods, path, field, location, req_key))
        made = [
            Entry(
                kind="http",
                framework=k,
                methods=list(m),
                path=p,
                field=fld,
                location=loc,
                required_fields=dict(req_key),
            )
            for k, m, p, fld, loc, req_key in sorted(
                entries, key=lambda e: (e[2], e[1], e[0], e[3] or "", e[4] or "", e[5])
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
) -> tuple[str | None, str | None, dict[str, str]]:
    """(field, location, required_fields) the flow takes its value from."""
    source = flow[0]
    if kind == "fastapi":
        return _fastapi_param(
            root,
            trees,
            py_files,
            source.file,
            fn,
            source.snippet.strip(),
            path,
            {s.line for s in flow if s.file == source.file},
        )
    line_nodes = [n for n in ast.walk(fn) if getattr(n, "lineno", None) == source.line]
    for node in line_nodes:
        read = _request_read(node)
        if read:
            return read[0], read[1], {}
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
                return field, location, {}
    for node in line_nodes:
        location = _request_part(node)
        if location:
            return None, location, {}
    return None, None, {}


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
    root: Path, trees: dict, py_files, file: str, fn, name: str, path: str, lines: set[int]
) -> tuple[str | None, str | None, dict[str, str]]:
    """(field, location, required_fields) for the handler parameter that is the source:
    the parameter itself, or for a model-typed one the model field the flow reads on its
    lines along with the model's required fields."""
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
            return name, "path", {}
        for marker in (*_markers(a.annotation), *_markers(defaults.get(name))):
            if marker in FASTAPI_PARTS:
                loc = FASTAPI_PARTS[marker]
                required = (
                    _model_required_fields(root, trees, py_files, file, a.annotation)
                    if loc == "json" and _is_model(root, trees, py_files, file, a.annotation)
                    else {}
                )
                return name, loc, required
        if {_name(n) for n in ast.walk(a.annotation or ast.Pass())} & REQUEST_OBJECTS:
            return None, None, {}  # the whole request: which part the flow reads is not shown here
        if _is_model(root, trees, py_files, file, a.annotation):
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
            required = _model_required_fields(root, trees, py_files, file, a.annotation)
            return (min(reads)[2] if reads else None), "json", required
        return name, "query", {}  # FastAPI's default for a plain scalar parameter
    return None, None, {}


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


def _build_file_index(files: list[str]) -> dict[str, list[str]]:
    """Map module suffix paths (e.g. `pkg/models.py`, `pkg/__init__.py`) to repo paths."""
    index: dict[str, list[str]] = {}
    for rel in files:
        norm = "/" + rel
        parts = norm.split("/")
        for i in range(1, len(parts)):
            tail = "/".join(parts[i:])
            index.setdefault(tail, []).append(rel)
    return index


def _import_files(root: Path, trees: dict, file_index, file: str, cls: str):
    """(rel, tree, original_name) for files under root that import `cls` (possibly aliased
    or via relative `from . import cls`) in `file`."""
    tree = _tree(root, trees, file)
    idx = file_index()
    pkg_parts = Path(file).parent.parts
    for node in getattr(tree, "body", []):
        if not isinstance(node, ast.ImportFrom):
            continue
        matched = [a for a in node.names if (a.asname or a.name) == cls]
        if not matched:
            continue
        orig = matched[0].name
        mod_path = node.module or ""
        if node.level:
            up = node.level - 1
            base_parts = pkg_parts[: max(0, len(pkg_parts) - up)] if up else pkg_parts
            rel_mod = "/".join([*base_parts, *(mod_path.split(".") if mod_path else [])])
            candidates = [rel_mod + ".py", rel_mod + "/__init__.py"] if rel_mod else ["__init__.py"]
            if not mod_path:
                sub = "/".join([*base_parts, orig])
                candidates.extend([sub + ".py", sub + "/__init__.py"])
        else:
            tail = mod_path.replace(".", "/")
            candidates = [f"{tail}.py", f"{tail}/__init__.py"]
        seen_rels: set[str] = set()
        for cand in candidates:
            for rel in idx.get(cand, ()):
                if rel not in seen_rels:
                    seen_rels.add(rel)
                    yield rel, _tree(root, trees, rel), orig


def _import_trees(root: Path, trees: dict, file_index, file: str, cls: str):
    """Trees of the files under root that `from module import cls` in `file` may name."""
    yield from (tree for _, tree, _ in _import_files(root, trees, file_index, file, cls))


def _is_enum(root: Path, trees: dict, file_index, file: str, cls: str) -> bool:
    """Whether class `cls`, defined in `file` or imported there from a module under root,
    has an Enum base."""
    candidates = [(_tree(root, trees, file), cls)] + [
        (tree, orig) for _, tree, orig in _import_files(root, trees, file_index, file, cls)
    ]
    for tree, target in candidates:
        for node in getattr(tree, "body", []):
            if isinstance(node, ast.ClassDef) and node.name == target:
                return any(_name(b) in ENUM_BASES for b in node.bases)
    return False


_SIMPLE_TYPES = {
    "str": "str",
    "int": "int",
    "float": "float",
    "bool": "bool",
    "bytes": "bytes",
    "UUID": "uuid",
    "date": "str",
    "datetime": "str",
    "time": "str",
    "timedelta": "str",
    "Decimal": "str",
    "list": "list",
    "List": "list",
    "Sequence": "list",
    "set": "list",
    "Set": "list",
    "tuple": "list",
    "Tuple": "list",
    "dict": "dict",
    "Dict": "dict",
    "Mapping": "dict",
    "Any": "any",
    "Literal": "str",
}


def _unwrap_model_name(annotation) -> str | None:
    """The class name of a FastAPI body model annotation, unwrapping Annotated/Optional/| None."""
    node = stores.unwrap_annotation(annotation)
    name = _name(node)
    return name if name and name not in SCALARS | WRAPPERS else None


def _find_class(root: Path, trees: dict, file_index, file: str, cls: str):
    """(rel, ClassDef) for `cls` defined in `file` or imported from another file under root."""
    candidates = [
        (file, _tree(root, trees, file), cls),
        *_import_files(root, trees, file_index, file, cls),
    ]
    for rel, tree, target in candidates:
        for node in getattr(tree, "body", []):
            if isinstance(node, ast.ClassDef) and node.name == target:
                return rel, node
    return None


def _is_field_required(value: ast.AST | None) -> bool:
    """Whether an AnnAssign value marks the field required (no value, Field(...), or Field(default=...))."""
    if value is None:
        return True
    if isinstance(value, ast.Call) and _name(value.func) == "Field":
        for kw in value.keywords:
            if kw.arg == "default_factory":
                return False
            if kw.arg == "default":
                return isinstance(kw.value, ast.Constant) and kw.value.value is Ellipsis
        if not value.args:
            return True
        return isinstance(value.args[0], ast.Constant) and value.args[0].value is Ellipsis
    return False


def _simple_type(root: Path, trees: dict, file_index, file: str, ann: ast.AST | None) -> str:
    """Simple JSON schema-like type name for a required model field annotation."""
    node = stores.unwrap_annotation(ann)
    if isinstance(node, ast.Subscript):
        head = _name(node.value)
        return _SIMPLE_TYPES.get(head, "any")
    name = _name(node)
    if not name:
        return "any"
    if name in _SIMPLE_TYPES:
        return _SIMPLE_TYPES[name]
    if _is_enum(root, trees, file_index, file, name):
        return "str"
    return "object"


def _model_required_fields(
    root: Path, trees: dict, py_files, file: str, annotation
) -> dict[str, str]:
    """Required field names and simple types of a FastAPI JSON body model, walking
    repo-defined base classes up to depth 4."""
    cls_name = _unwrap_model_name(annotation)
    if not cls_name:
        return {}
    found = _find_class(root, trees, py_files, file, cls_name)
    if found is None:
        return {}

    def collect(
        rel: str, cls_node: ast.ClassDef, depth: int, seen: set[tuple[str, str]]
    ) -> dict[str, str | None]:
        key = (rel, cls_node.name)
        if depth > 4 or key in seen:
            return {}
        seen.add(key)
        fields: dict[str, str | None] = {}
        for base in cls_node.bases:
            base_name = _name(base)
            if not base_name or base_name in ("BaseModel", "object"):
                continue
            parent = _find_class(root, trees, py_files, rel, base_name)
            if parent is not None:
                fields.update(collect(parent[0], parent[1], depth + 1, seen))
        for stmt in cls_node.body:
            if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
                continue
            fname = stmt.target.id
            if fname.startswith("_") or fname == "model_config":
                continue
            if (
                isinstance(stmt.annotation, ast.Subscript)
                and _name(stmt.annotation.value) == "ClassVar"
            ):
                continue
            if _is_field_required(stmt.value):
                fields[fname] = _simple_type(root, trees, py_files, rel, stmt.annotation)
            else:
                fields[fname] = None  # subclass default overrides required parent field
        return fields

    raw = collect(found[0], found[1], 0, set())
    return {k: v for k, v in sorted(raw.items()) if v is not None}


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


def _enclosing_fn(tree, line: int):
    """The innermost FunctionDef / AsyncFunctionDef containing `line`, else None."""
    fn = None
    for node in ast.walk(tree) if tree is not None else []:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and (
            node.lineno <= line <= (node.end_lineno or node.lineno)
        ):
            if fn is None or node.lineno > fn.lineno:
                fn = node
    return fn


def _mcp_tool(
    tree, fn, rel: str, line: int, snippet: str, mcp_map: dict[tuple[str, int], str]
) -> Entry | None:
    """The MCP tool whose argument the source line reads, as the server serves it: a
    FastMCP `@x.tool(name=...)` or indirect `x.tool(...)(fn)` / `x.add_tool(fn)`
    function, or a branch of a low-level `@x.call_tool()` dispatcher (`if name == X:`
    or `case X`) whose X resolves to a string."""
    if fn is None:
        return None
    params = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    for deco in fn.decorator_list:
        call = deco if isinstance(deco, ast.Call) else None
        attr = _name(call.func if call else deco)
        target = call.func if call else deco
        receiver = target.value if isinstance(target, ast.Attribute) and attr == "tool" else None
        if isinstance(receiver, ast.Name) and receiver.id in _fastmcp_names(tree):
            name = stores.served_tool_name(call, fn.name)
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
    served = mcp_map.get((rel, fn.lineno))
    if served is not None:
        args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
        field = snippet if any(a.arg == snippet for a in args) else None
        return Entry(
            kind="mcp", framework="fastmcp", tool=served, field=field, location="arguments"
        )
    return None


_MCP_SERVERS = [re.compile(r) for r in stores.DEFAULT_MCP_SERVERS]


def _mcp_registrations(
    root: Path, files: list[str], trees: dict[str, ast.Module | None]
) -> dict[tuple[str, int], str]:
    """Map `(rel, fn_lineno)` to served FastMCP tool name across the repo using the
    shared `stores.scan_tool_registrations` helper, seeding `trees` so files are not
    re-parsed later in `attach()`."""
    if not files:
        return {}
    repo = stores._Repo(root, files)
    for mod in repo.mods.values():
        trees.setdefault(mod.rel, mod.tree)
    mcp_names, _, _ = stores.scan_tool_registrations(repo, _MCP_SERVERS)
    return mcp_names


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


def _agent_tool(tree, fn, snippet: str) -> Entry | None:
    """The in-process agent tool whose argument the source line reads: a `@tool`,
    `@function_tool`, or `@agent.tool`/`@agent.tool_plain` function, a `Tool` /
    `StructuredTool` / `FunctionTool` wrapper referencing it, or a module-level tool
    registry dict mapping a string name to the function."""
    if tree is None or fn is None:
        return None
    args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
    field = snippet if any(a.arg == snippet for a in args) else None

    # Single pass: collect exact import origin per local symbol and wrapper calls.
    origins: dict[str, str] = {}
    calls: list[ast.Call] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                origins[a.asname or a.name] = node.module
        elif isinstance(node, ast.Call):
            calls.append(node)

    def framework_from_origin(origin: str) -> str:
        top = origin.split(".")[0]
        if top in ("langchain", "langchain_core"):
            return "langchain"
        if top == "crewai":
            return "crewai"
        if top == "smolagents":
            return "smolagents"
        if top == "agents":
            return "openai-agents"
        if top == "pydantic_ai":
            return "pydantic-ai"
        return "agent"

    def kw_str(call: ast.Call | None, *keys: str) -> str | None:
        if call is None:
            return None
        for kw in call.keywords:
            if (
                kw.arg in keys
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
            ):
                return kw.value.value
        return None

    for deco in fn.decorator_list:
        call = deco if isinstance(deco, ast.Call) else None
        target = call.func if call else deco
        name = _name(target)
        if name == "tool" and isinstance(target, ast.Name):
            origin = origins.get(target.id, "")
            if origin.split(".")[0] in ("fastmcp", "mcp"):
                continue
            served = kw_str(call, "name") or (
                call.args[0].value
                if call
                and call.args
                and isinstance(call.args[0], ast.Constant)
                and isinstance(call.args[0].value, str)
                else fn.name
            )
            return Entry(
                kind="agent",
                framework=framework_from_origin(origin),
                tool=served,
                field=field,
                location="arguments",
            )
        if name == "function_tool" and isinstance(target, ast.Name):
            origin = origins.get(target.id, "")
            served = kw_str(call, "name_override", "name") or fn.name
            return Entry(
                kind="agent",
                framework=framework_from_origin(origin) if origin else "agent",
                tool=served,
                field=field,
                location="arguments",
            )
        if isinstance(target, ast.Attribute) and name in ("tool", "tool_plain"):
            is_pai = any(o.split(".")[0] == "pydantic_ai" for o in origins.values())
            served = kw_str(call, "name") or fn.name
            return Entry(
                kind="agent",
                framework="pydantic-ai" if is_pai else "agent",
                tool=served,
                field=field,
                location="arguments",
            )

    wrapper_names = {"Tool", "StructuredTool", "FunctionTool", "from_function"}
    for node in calls:
        wname = _name(node.func)
        if wname not in wrapper_names:
            continue
        recv = (
            node.func.value.id
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
            else wname
        )
        origin = origins.get(recv, "")
        if origin.split(".")[0] in ("fastmcp", "mcp"):
            continue
        refs = [
            kw.value
            for kw in node.keywords
            if kw.arg in ("func", "coroutine", "fn", "on_invoke_tool")
        ]
        refs.extend(a for a in node.args[:2] if isinstance(a, ast.Name))
        if any(isinstance(r, ast.Name) and r.id == fn.name for r in refs):
            served = kw_str(node, "name") or fn.name
            fw = framework_from_origin(origin)
            return Entry(
                kind="agent",
                framework=fw,
                tool=served,
                field=field,
                location="arguments",
            )

    for stmt in tree.body:
        value = stmt.value if isinstance(stmt, ast.Assign | ast.AnnAssign) else None
        if isinstance(value, ast.Dict):
            for k, v in zip(value.keys, value.values, strict=True):
                if (
                    isinstance(k, ast.Constant)
                    and isinstance(k.value, str)
                    and isinstance(v, ast.Name)
                    and v.id == fn.name
                ):
                    return Entry(
                        kind="agent",
                        framework="agent",
                        tool=k.value,
                        field=field,
                        location="arguments",
                    )
    return None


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
