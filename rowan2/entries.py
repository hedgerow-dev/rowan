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
"""

from __future__ import annotations

import ast
from pathlib import Path

from rowan2 import authz
from rowan2.schema import Entry, Finding, FlowStep, SourceKind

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
    """The findings, each http_input one inside a route given its entries."""
    if not any(f.source_kind == SourceKind.http_input for f in findings):
        return findings
    mounts: dict[tuple[str, int], list[tuple[str, str, str]]] = {}
    for rel, line, kind, method, path in authz.py_routes(root):
        mounts.setdefault((rel, line), []).append((kind, method, path))
    trees: dict[str, ast.Module | None] = {}
    out = []
    for f in findings:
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
            field, location = _field(fn, f.flow, kind, path)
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
    tree = trees.get(source.file, 0)
    if tree == 0:
        try:
            tree = ast.parse((root / source.file).read_text(encoding="utf-8"))
        except (OSError, SyntaxError, ValueError):
            tree = None
        trees[source.file] = tree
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


def _field(fn, flow: list[FlowStep], kind: str, path: str) -> tuple[str | None, str | None]:
    """(field, location) the flow takes its value from, either None when not shown."""
    source = flow[0]
    if kind == "fastapi":
        return _fastapi_param(fn, source.snippet.strip(), path)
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


def _fastapi_param(fn, name: str, path: str) -> tuple[str | None, str | None]:
    """(parameter, location) for the handler parameter that is the source."""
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
        return name, "query"  # FastAPI's default for a plain scalar parameter
    return None, None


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
