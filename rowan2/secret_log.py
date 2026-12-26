"""Whole-object Pydantic / dataclass secret logging check (CWE-532).

Reports logging calls that serialize an entire Pydantic model (BaseModel,
BaseSettings, SQLModel) or @dataclass instance whose class (or a nested model
field on it) declares a plaintext credential field without SecretStr,
SecretBytes, repr=False, exclude=True, or a custom __repr__/__str__.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from rowan2 import opengrep
from rowan2.schema import (
    EvidenceTier,
    Finding,
    FlowStep,
    Severity,
    SourceKind,
    StepKind,
    unshipped,
)

RULE = "py-secret-object-in-log"

_MODEL_BASES = frozenset(["BaseModel", "BaseSettings", "SQLModel"])
_LOG_LEVELS = frozenset(
    [
        "debug",
        "info",
        "warning",
        "warn",
        "error",
        "critical",
        "exception",
        "log",
        "fatal",
        "msg",
    ]
)
_LOG_RECEIVER = re.compile(r"(?i)^_?(?:log|logger|logging)$")
_REDACT_CALL = re.compile(
    r"(?i)redact|mask|obfuscate|sanitize|scrub|censor|safe_?repr|strip_?secret|anonymiz"
)
_SAFE_INSPECT_CALL = frozenset(["type", "isinstance", "issubclass", "bool", "len", "id", "hash"])
_DUMP_METHODS = frozenset(["model_dump", "model_dump_json", "dict", "json"])
_DUMP_FUNCS = frozenset(["str", "repr", "asdict", "vars", "dumps", "pformat"])
_SECRET_TYPES = frozenset(["SecretStr", "SecretBytes"])
_NON_SECRET_TYPES = frozenset(
    [
        "bool",
        "int",
        "float",
        "Path",
        "PurePath",
        "PosixPath",
        "WindowsPath",
        "datetime",
        "date",
        "timedelta",
        "Literal",
        "Enum",
        "IntEnum",
        "StrEnum",
    ]
)
_SECRET_FIELD = re.compile(
    r"(?i)^(?:[a-z0-9_]+_)?(?:password|passwd|passphrase|secret|api_?key|private_?key"
    r"|client_?secret|signing_?key|encryption_?key|auth_?token|access_?token"
    r"|refresh_?token|bearer_?token|session_?token|api_?token|bot_?token|master_?key)$"
)
_MODEL_HINT = re.compile(rb"\b(?:BaseModel|BaseSettings|SQLModel|dataclass)\b")
_CLASS_HINT = re.compile(rb"^\s*class\s+", re.M)
_LOG_HINT = re.compile(
    rb"(?i)\b_?(?:log|logger|logging)\.(?:debug|info|warning|warn|error|critical|exception|log|fatal|msg)\b"
)


@dataclass
class _ClassInfo:
    rel: str
    name: str
    is_dataclass: bool
    has_custom_repr: bool
    bases: list[str]
    # (field_name, field_line, type_names, repr_hidden, dump_hidden, is_direct_secret)
    fields: list[tuple[str, int, list[str], bool, bool, bool]]


@dataclass
class _ModelIndex:
    root: Path
    imports: dict[str, dict[str, str]] = field(default_factory=dict)
    modules: dict[str, str] = field(default_factory=dict)
    classes: dict[tuple[str, str], _ClassInfo] = field(default_factory=dict)
    by_name: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    model_keys: set[tuple[str, str]] = field(default_factory=set)
    effective_custom_repr: set[tuple[str, str]] = field(default_factory=set)
    field_models: dict[tuple[str, str], dict[str, tuple[str, str]]] = field(default_factory=dict)
    # cls_key -> {field_name: (src_file, src_line, field_path)}
    repr_secrets: dict[tuple[str, str], dict[str, tuple[str, int, str]]] = field(
        default_factory=dict
    )
    dump_secrets: dict[tuple[str, str], dict[str, tuple[str, int, str]]] = field(
        default_factory=dict
    )
    _lines_cache: dict[str, list[str]] = field(default_factory=dict)

    def line_text(self, rel: str, lineno: int) -> str:
        lines = self._lines_cache.get(rel)
        if lines is None:
            data = opengrep.read_source(self.root / rel, self.root)
            lines = data.decode("utf-8", errors="replace").split("\n") if data is not None else []
            self._lines_cache[rel] = lines
        return lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""

    def _matches_repo_module(self, mod: str) -> bool:
        if not mod:
            return False
        return any(
            _same_module(m, mod) or m.startswith(mod + ".") for m in self.modules.values() if m
        )

    def resolve_class(self, name: str, rel: str) -> tuple[str, str] | None:
        if (rel, name) in self.by_name.get(name, ()):
            return (rel, name)
        imp = self.imports.get(rel, {}).get(name)
        if imp:
            parts = imp.rsplit(".", 1)
            orig = parts[-1]
            mod = parts[0] if len(parts) > 1 else ""
            cands = self.by_name.get(orig, ())
            matched = [
                k
                for k in cands
                if _same_module(self.modules.get(k[0], ""), mod)
                or (mod and self.modules.get(k[0], "").startswith(mod + "."))
            ]
            return matched[0] if len(matched) == 1 else None
        cands = self.by_name.get(name, ())
        return cands[0] if len(cands) == 1 else None

    def annotation_model(self, ann: ast.AST | None, rel: str) -> tuple[str, str] | None:
        tnames, _, _ = _parse_annotation(ann)
        for tname in tnames:
            if tname in ("Optional", "Union", "Annotated", "None", "list", "dict", "set", "tuple"):
                continue
            key = self.resolve_class(tname, rel)
            if key in self.model_keys:
                return key
        return None

    def infer_rhs(
        self,
        rhs: ast.AST | None,
        rel: str,
        env: dict[str, tuple[str, str]],
        self_attrs: dict[str, tuple[str, str]],
    ) -> tuple[str, str] | None:
        if rhs is None:
            return None
        while isinstance(rhs, ast.Await):
            rhs = rhs.value
        if isinstance(rhs, ast.Call):
            if isinstance(rhs.func, ast.Attribute):
                dotted = _dotted_name(rhs.func.value)
                if not dotted:
                    return None
                root_imp = self.imports.get(rel, {}).get(dotted[0])
                if root_imp is None:
                    return None
                mod = ".".join([root_imp, *dotted[1:]])
                if not self._matches_repo_module(mod):
                    return None
                cands = self.by_name.get(rhs.func.attr, ())
                matched = [
                    k
                    for k in cands
                    if _same_module(self.modules.get(k[0], ""), mod)
                    or self.modules.get(k[0], "").startswith(mod + ".")
                ]
                if len(matched) == 1 and matched[0] in self.model_keys:
                    return matched[0]
                return None
            key = self.resolve_class(_tail_name(rhs.func), rel)
            if key in self.model_keys:
                return key
        return self.resolve_expr(rhs, env, self_attrs)

    def resolve_expr(
        self,
        expr: ast.AST,
        env: dict[str, tuple[str, str]],
        self_attrs: dict[str, tuple[str, str]],
    ) -> tuple[str, str] | None:
        if isinstance(expr, ast.Name):
            return env.get(expr.id)
        if isinstance(expr, ast.Attribute):
            if isinstance(expr.value, ast.Name) and expr.value.id == "self":
                return self_attrs.get(expr.attr)
            parent_cls = self.resolve_expr(expr.value, env, self_attrs)
            if parent_cls is not None:
                return self.field_models.get(parent_cls, {}).get(expr.attr)
        return None

    def secrets_for(self, cls_key: tuple[str, str], mode: str) -> dict[str, tuple[str, int, str]]:
        return (
            self.dump_secrets.get(cls_key, {})
            if mode == "dump"
            else self.repr_secrets.get(cls_key, {})
        )

    def primary_secret(self, cls_key: tuple[str, str], mode: str) -> tuple[str, int, str]:
        fields = self.secrets_for(cls_key, mode)
        first_name = sorted(fields)[0]
        return fields[first_name]


def _dotted_name(node: ast.AST) -> list[str]:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return []
    parts.append(cur.id)
    parts.reverse()
    return parts


def _tail_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _tail_name(node.func)
    return ""


def _field_flags(value: ast.AST | None) -> tuple[bool, bool]:
    """Return `(repr_hidden, dump_hidden)` for a Field(...) / field(...) call."""
    if not (isinstance(value, ast.Call) and _tail_name(value.func) in ("Field", "field")):
        return False, False
    repr_off = False
    dump_off = False
    for kw in value.keywords:
        if kw.arg == "repr" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
            repr_off = True
        if kw.arg == "exclude" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            dump_off = True
    return repr_off, dump_off


def _parse_annotation(ann: ast.AST | None) -> tuple[list[str], bool, bool]:
    """Return `(type_names, repr_hidden, dump_hidden)` for an annotation.
    Unwraps `Annotated[T, *meta]`, skips non-instance wrappers (`ClassVar`, `type`,
    `Type`, `Callable`), and parses stringified forward references with `ast.parse`."""
    if ann is None:
        return [], False, False
    if isinstance(ann, ast.Subscript):
        head = _tail_name(ann.value)
        if head in ("ClassVar", "type", "Type", "Callable"):
            return [], False, False
        if head == "Literal":
            return ["Literal"], False, False
        if head == "Annotated":
            elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
            if not elts:
                return [], False, False
            tnames, rh, dh = _parse_annotation(elts[0])
            for meta in elts[1:]:
                mr, md = _field_flags(meta)
                rh = rh or mr
                dh = dh or md
            return tnames, rh, dh
        names, rh, dh = _parse_annotation(ann.value)
        s_names, s_rh, s_dh = _parse_annotation(ann.slice)
        return names + s_names, rh or s_rh, dh or s_dh
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        ln, lrh, ldh = _parse_annotation(ann.left)
        rn, rrh, rdh = _parse_annotation(ann.right)
        return ln + rn, lrh or rrh, ldh or rdh
    if isinstance(ann, ast.Tuple):
        out: list[str] = []
        rh = False
        dh = False
        for elt in ann.elts:
            en, erh, edh = _parse_annotation(elt)
            out.extend(en)
            rh = rh or erh
            dh = dh or edh
        return out, rh, dh
    if isinstance(ann, ast.Name):
        return [ann.id], False, False
    if isinstance(ann, ast.Attribute):
        return [ann.attr], False, False
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        try:
            parsed = ast.parse(ann.value, mode="eval").body
        except SyntaxError:
            return re.findall(r"[A-Za-z_]\w*", ann.value), False, False
        return _parse_annotation(parsed)
    return [], False, False


def _is_dataclass_decorator(deco: ast.AST) -> tuple[bool, bool]:
    """Return `(is_dataclass, repr_disabled)` for a class decorator."""
    target = deco.func if isinstance(deco, ast.Call) else deco
    if _tail_name(target) != "dataclass":
        return False, False
    repr_off = False
    if isinstance(deco, ast.Call):
        for kw in deco.keywords:
            if kw.arg == "repr" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                repr_off = True
    return True, repr_off


def _imports_in_tree(tree: ast.Module) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                out[local] = f"{mod}.{alias.name}" if mod else alias.name
    return out


def _module_name(rel: str) -> str:
    p = rel[:-3] if rel.endswith(".py") else rel
    if p.endswith("/__init__"):
        p = p[: -len("/__init__")]
    return p.replace("/", ".")


def _same_module(mod: str, imported: str) -> bool:
    if not mod or not imported:
        return False
    return mod == imported or mod.endswith("." + imported) or imported.endswith("." + mod)


def _analyze_class(rel: str, cls: ast.ClassDef) -> _ClassInfo:
    is_dc = False
    dc_repr_off = False
    for deco in cls.decorator_list:
        dc, roff = _is_dataclass_decorator(deco)
        if dc:
            is_dc = True
            dc_repr_off = dc_repr_off or roff
    has_custom_repr = dc_repr_off or any(
        isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef)
        and item.name in ("__repr__", "__str__")
        for item in cls.body
    )
    bases = [_tail_name(b) for b in cls.bases if _tail_name(b)]
    fields: list[tuple[str, int, list[str], bool, bool, bool]] = []
    for item in cls.body:
        if not (isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)):
            continue
        fname = item.target.id
        if fname.startswith("_"):
            continue
        if (
            isinstance(item.annotation, ast.Subscript)
            and _tail_name(item.annotation.value) == "ClassVar"
        ):
            continue
        tnames, ann_rh, ann_dh = _parse_annotation(item.annotation)
        val_rh, val_dh = _field_flags(item.value)
        repr_hidden = ann_rh or val_rh
        dump_hidden = ann_dh or val_dh
        non_none = [t for t in tnames if t not in ("None", "Optional", "Union", "Annotated")]
        has_secret_wrapper = any(t in _SECRET_TYPES for t in non_none)
        is_non_secret_type = bool(non_none) and all(t in _NON_SECRET_TYPES for t in non_none)
        is_direct_secret = (
            not has_secret_wrapper and not is_non_secret_type and bool(_SECRET_FIELD.match(fname))
        )
        fields.append((fname, item.lineno, tnames, repr_hidden, dump_hidden, is_direct_secret))
    return _ClassInfo(
        rel=rel,
        name=cls.name,
        is_dataclass=is_dc,
        has_custom_repr=has_custom_repr,
        bases=bases,
        fields=fields,
    )


def _is_log_call(call: ast.Call) -> bool:
    if not isinstance(call.func, ast.Attribute):
        return False
    if call.func.attr not in _LOG_LEVELS:
        return False
    return bool(_LOG_RECEIVER.match(_tail_name(call.func.value)))


def _include_exposes_secret(include_expr: ast.AST, secret_names: set[str]) -> bool:
    """True if a literal `include={...}` argument exposes any secret field name (or is dynamic)."""
    if isinstance(include_expr, ast.Set | ast.List | ast.Tuple):
        if all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in include_expr.elts):
            return any(e.value in secret_names for e in include_expr.elts)
        return True
    if isinstance(include_expr, ast.Dict):
        if all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in include_expr.keys):
            return any(k.value in secret_names for k in include_expr.keys)
        return True
    return True


def _logged_secret_models(
    expr: ast.AST,
    index: _ModelIndex,
    env: dict[str, tuple[str, str]],
    self_attrs: dict[str, tuple[str, str]],
) -> list[tuple[tuple[str, str], str]]:
    """Return `(cls_key, mode)` pairs (`mode` in `{"repr", "dump"}`) serialized whole by `expr`."""
    found: list[tuple[tuple[str, str], str]] = []

    def _visit(node: ast.AST) -> None:
        if isinstance(node, ast.Call):
            cname = _tail_name(node.func)
            if cname in _SAFE_INSPECT_CALL or _REDACT_CALL.search(cname):
                return
            if cname in _DUMP_FUNCS:
                mode = "dump" if cname in ("asdict", "vars") else "repr"
                for a in node.args:
                    _visit_mode(a, mode)
                return
            if isinstance(node.func, ast.Attribute):
                mname = node.func.attr
                if mname in _DUMP_METHODS:
                    if any(k.arg == "exclude" for k in node.keywords):
                        return
                    cls_key = index.resolve_expr(node.func.value, env, self_attrs)
                    if cls_key is None:
                        return
                    secrets = index.secrets_for(cls_key, "dump")
                    if not secrets:
                        return
                    inc = next((k.value for k in node.keywords if k.arg == "include"), None)
                    if inc is not None and not _include_exposes_secret(inc, set(secrets)):
                        return
                    found.append((cls_key, "dump"))
                    return
                if mname == "format":
                    for a in node.args:
                        _visit(a)
                    for kw in node.keywords:
                        _visit(kw.value)
                    return
                return
            return
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    _visit(v.value)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            _visit(node.right)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            _visit(node.left)
            _visit(node.right)
            return
        if isinstance(node, ast.Tuple | ast.List | ast.Set):
            for elt in node.elts:
                _visit(elt)
            return
        if isinstance(node, ast.Dict):
            for v in node.values:
                if v is not None:
                    _visit(v)
            return
        cls_key = index.resolve_expr(node, env, self_attrs)
        if cls_key in index.repr_secrets:
            found.append((cls_key, "repr"))

    def _visit_mode(node: ast.AST, mode: str) -> None:
        if mode == "repr":
            _visit(node)
            return
        cls_key = index.resolve_expr(node, env, self_attrs)
        if cls_key is not None and index.secrets_for(cls_key, "dump"):
            found.append((cls_key, "dump"))

    _visit(expr)
    return found


def _own_expr_nodes(stmt: ast.stmt):
    """Yield expression nodes directly in `stmt`, skipping nested statement bodies,
    functions, and classes."""
    child_exprs: list[ast.AST] = []
    for field_name, val in ast.iter_fields(stmt):
        if field_name in ("body", "orelse", "finalbody", "handlers", "cases"):
            continue
        if isinstance(val, ast.AST):
            child_exprs.append(val)
        elif isinstance(val, list):
            for x in val:
                if isinstance(x, ast.AST) and not isinstance(x, ast.stmt):
                    child_exprs.append(x)
    stack = list(child_exprs)
    while stack:
        n = stack.pop()
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        yield n
        stack.extend(ast.iter_child_nodes(n))


def _own_stmts(stmts: list[ast.stmt]):
    """Yield statements inside a function body without descending into nested defs/classes."""
    for stmt in stmts:
        if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        yield stmt
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, attr, None)
            if isinstance(sub, list) and sub and isinstance(sub[0], ast.stmt):
                yield from _own_stmts(sub)
        for handler in getattr(stmt, "handlers", ()):
            yield from _own_stmts(handler.body)
        for case in getattr(stmt, "cases", ()):
            yield from _own_stmts(case.body)


def _bind_stmt_model(
    stmt: ast.stmt,
    index: _ModelIndex,
    rel: str,
    env: dict[str, tuple[str, str]],
    self_attrs: dict[str, tuple[str, str]],
) -> tuple[ast.AST | None, tuple[str, str] | None, bool]:
    """Return `(target, resolved_model, has_rhs)` for an Assign or AnnAssign statement."""
    if isinstance(stmt, ast.AnnAssign):
        mk = index.annotation_model(stmt.annotation, rel)
        if mk is None and stmt.value is not None:
            mk = index.infer_rhs(stmt.value, rel, env, self_attrs)
        return stmt.target, mk, stmt.value is not None
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        mk = index.infer_rhs(stmt.value, rel, env, self_attrs)
        return stmt.targets[0], mk, True
    return None, None, False


def _emit_for_call(
    call: ast.Call,
    index: _ModelIndex,
    rel: str,
    env: dict[str, tuple[str, str]],
    self_attrs: dict[str, tuple[str, str]],
    seen_sinks: set[tuple[str, int, tuple[str, str]]],
    findings: list[Finding],
) -> None:
    if not _is_log_call(call):
        return
    hits: list[tuple[tuple[str, str], str]] = []
    for a in call.args:
        hits.extend(_logged_secret_models(a, index, env, self_attrs))
    for kw in call.keywords:
        if kw.arg in ("exc_info", "stack_info", "stacklevel"):
            continue
        hits.extend(_logged_secret_models(kw.value, index, env, self_attrs))
    for cls_key, mode in hits:
        dedup = (rel, call.lineno, cls_key)
        if dedup in seen_sinks:
            continue
        seen_sinks.add(dedup)
        s_rel, s_line, s_path = index.primary_secret(cls_key, mode)
        cls_name = cls_key[1]
        findings.append(
            Finding(
                rule=RULE,
                cwe="CWE-532",
                base_severity=Severity.medium,
                evidence_tier=EvidenceTier.pattern_only,
                source_kind=SourceKind.credential,
                flow=[
                    FlowStep(
                        file=s_rel,
                        line=s_line,
                        snippet=index.line_text(s_rel, s_line),
                        kind=StepKind.source,
                        note=f"{s_path} is a plaintext secret field without SecretStr or repr=False",
                    ),
                    FlowStep(
                        file=rel,
                        line=call.lineno,
                        snippet=index.line_text(rel, call.lineno),
                        kind=StepKind.sink,
                        note=f"whole {cls_name} instance written to log",
                    ),
                ],
                message=(
                    f"Logging a whole {cls_name} instance writes plaintext secret field "
                    f"{s_path} to the log. Use SecretStr / Field(repr=False) / "
                    "field(repr=False), define a redacting __repr__, or log only safe fields."
                ),
            )
        )


def _apply_param_env(
    args: ast.arguments, index: _ModelIndex, rel: str, env: dict[str, tuple[str, str]]
) -> None:
    for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
        mk = index.annotation_model(arg.annotation, rel)
        if mk is not None:
            env[arg.arg] = mk
        else:
            env.pop(arg.arg, None)
    if args.vararg is not None:
        env.pop(args.vararg.arg, None)
    if args.kwarg is not None:
        env.pop(args.kwarg.arg, None)


def _scan_stmts(
    stmts: list[ast.stmt],
    index: _ModelIndex,
    rel: str,
    env: dict[str, tuple[str, str]],
    self_attrs: dict[str, tuple[str, str]],
    seen_sinks: set[tuple[str, int, tuple[str, str]]],
    findings: list[Finding],
) -> dict[str, tuple[str, str]]:
    cur_env = dict(env)
    for stmt in stmts:
        if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
            _scan_func(stmt, index, rel, cur_env, self_attrs, seen_sinks, findings)
            continue
        if isinstance(stmt, ast.ClassDef):
            _scan_class(stmt, index, rel, cur_env, seen_sinks, findings)
            continue
        for sub in _own_expr_nodes(stmt):
            if isinstance(sub, ast.Call):
                _emit_for_call(sub, index, rel, cur_env, self_attrs, seen_sinks, findings)
        tgt, mk, has_rhs = _bind_stmt_model(stmt, index, rel, cur_env, self_attrs)
        if isinstance(tgt, ast.Name):
            if mk is not None:
                cur_env[tgt.id] = mk
            elif has_rhs:
                cur_env.pop(tgt.id, None)
        branch_envs: list[dict[str, tuple[str, str]]] = []
        for attr in ("body", "orelse", "finalbody"):
            sub_stmts = getattr(stmt, attr, None)
            if isinstance(sub_stmts, list) and sub_stmts and isinstance(sub_stmts[0], ast.stmt):
                b_env = _scan_stmts(
                    sub_stmts, index, rel, cur_env, self_attrs, seen_sinks, findings
                )
                branch_envs.append(b_env)
        for handler in getattr(stmt, "handlers", ()):
            _scan_stmts(handler.body, index, rel, cur_env, self_attrs, seen_sinks, findings)
        for case in getattr(stmt, "cases", ()):
            b_env = _scan_stmts(case.body, index, rel, cur_env, self_attrs, seen_sinks, findings)
            branch_envs.append(b_env)
        if isinstance(stmt, ast.Try) and branch_envs:
            # Propagate bindings from try body (handlers that exit don't overwrite cfg).
            cur_env = branch_envs[0]
        elif isinstance(stmt, ast.If) and branch_envs:
            if len(branch_envs) == 2:
                merged: dict[str, tuple[str, str]] = {}
                for k, v in branch_envs[0].items():
                    if branch_envs[1].get(k) == v:
                        merged[k] = v
                cur_env = merged
            else:
                for k in list(cur_env):
                    if branch_envs[0].get(k) != cur_env[k]:
                        cur_env.pop(k, None)
    return cur_env


def _scan_func(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    index: _ModelIndex,
    rel: str,
    outer_env: dict[str, tuple[str, str]],
    self_attrs: dict[str, tuple[str, str]],
    seen_sinks: set[tuple[str, int, tuple[str, str]]],
    findings: list[Finding],
) -> None:
    fenv = dict(outer_env)
    _apply_param_env(fn.args, index, rel, fenv)
    _scan_stmts(fn.body, index, rel, fenv, self_attrs, seen_sinks, findings)


def _scan_class(
    cls: ast.ClassDef,
    index: _ModelIndex,
    rel: str,
    outer_env: dict[str, tuple[str, str]],
    seen_sinks: set[tuple[str, int, tuple[str, str]]],
    findings: list[Finding],
) -> None:
    self_attrs: dict[str, tuple[str, str]] = {}
    cls_key = (rel, cls.name)
    if cls_key in index.field_models:
        self_attrs.update(index.field_models[cls_key])
    for item in cls.body:
        if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
            mk = index.annotation_model(item.annotation, rel)
            if mk is not None:
                self_attrs[item.target.id] = mk
    for item in cls.body:
        if not isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        init_env = dict(outer_env)
        _apply_param_env(item.args, index, rel, init_env)
        for stmt in _own_stmts(item.body):
            tgt, mk, has_rhs = _bind_stmt_model(stmt, index, rel, init_env, self_attrs)
            if isinstance(tgt, ast.Name):
                if mk is not None:
                    init_env[tgt.id] = mk
                elif has_rhs:
                    init_env.pop(tgt.id, None)
            elif (
                isinstance(tgt, ast.Attribute)
                and isinstance(tgt.value, ast.Name)
                and tgt.value.id == "self"
                and mk is not None
            ):
                self_attrs[tgt.attr] = mk
    for item in cls.body:
        if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
            _scan_func(item, index, rel, outer_env, self_attrs, seen_sinks, findings)
        elif isinstance(item, ast.ClassDef):
            _scan_class(item, index, rel, outer_env, seen_sinks, findings)


def _index_classes_in_tree(tree: ast.Module, rel: str, index: _ModelIndex) -> None:
    """Index top-level classes without letting nested classes (e.g. Pydantic v1 `class Config:`)
    clobber a top-level class of the same name."""
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            key = (rel, node.name)
            index.classes[key] = _analyze_class(rel, node)
            if key not in index.by_name.get(node.name, ()):
                index.by_name.setdefault(node.name, []).append(key)
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            key = (rel, node.name)
            if key in index.classes:
                continue
            index.classes[key] = _analyze_class(rel, node)
            index.by_name.setdefault(node.name, []).append(key)


def _build_index(root: Path, class_files: list[str]) -> _ModelIndex:
    index = _ModelIndex(root=root)
    for rel in sorted(class_files):
        data = opengrep.read_source(root / rel, root)
        tree = opengrep.parse_python(data) if data is not None else None
        if tree is None:
            continue
        index.imports[rel] = _imports_in_tree(tree)
        index.modules[rel] = _module_name(rel)
        _index_classes_in_tree(tree, rel, index)

    index.model_keys = {
        k
        for k, info in index.classes.items()
        if info.is_dataclass or any(b in _MODEL_BASES for b in info.bases)
    }
    index.effective_custom_repr = {k for k, info in index.classes.items() if info.has_custom_repr}
    changed = True
    while changed:
        changed = False
        for k, info in index.classes.items():
            for base in info.bases:
                bkey = index.resolve_class(base, info.rel)
                if bkey in index.model_keys and k not in index.model_keys:
                    index.model_keys.add(k)
                    changed = True
                if bkey in index.effective_custom_repr and k not in index.effective_custom_repr:
                    index.effective_custom_repr.add(k)
                    changed = True

    for k in sorted(index.model_keys):
        info = index.classes[k]
        fmap: dict[str, tuple[str, str]] = {}
        rfields: dict[str, tuple[str, int, str]] = {}
        dfields: dict[str, tuple[str, int, str]] = {}
        for fname, fline, tnames, repr_hidden, dump_hidden, is_direct in info.fields:
            if not repr_hidden or not dump_hidden:
                for tn in tnames:
                    tkey = index.resolve_class(tn, info.rel)
                    if tkey in index.model_keys:
                        fmap[fname] = tkey
                        break
            if is_direct:
                src = (info.rel, fline, f"{info.name}.{fname}")
                if not repr_hidden and k not in index.effective_custom_repr:
                    rfields[fname] = src
                if not dump_hidden:
                    dfields[fname] = src
        index.field_models[k] = fmap
        if rfields:
            index.repr_secrets[k] = rfields
        if dfields:
            index.dump_secrets[k] = dfields

    changed = True
    while changed:
        changed = False
        for k in sorted(index.model_keys):
            info = index.classes[k]
            declared = {fn: (rh, dh, direct) for fn, _, _, rh, dh, direct in info.fields}
            # Inherit model-typed fields unless overridden by this subclass.
            for base in info.bases:
                bkey = index.resolve_class(base, info.rel)
                if bkey not in index.model_keys:
                    continue
                for fname, target_k in index.field_models.get(bkey, {}).items():
                    if fname not in index.field_models[k] and fname not in declared:
                        index.field_models[k][fname] = target_k
                        changed = True

            # Propagate repr secrets (respecting inherited/own custom __repr__ and repr=False).
            if k not in index.effective_custom_repr:
                rcur = index.repr_secrets.get(k, {})
                for base in info.bases:
                    bkey = index.resolve_class(base, info.rel)
                    for fname, src in index.repr_secrets.get(bkey, {}).items():
                        if fname in rcur:
                            continue
                        if fname in declared and (declared[fname][0] or not declared[fname][2]):
                            continue
                        rcur = {**rcur, fname: src}
                        index.repr_secrets[k] = rcur
                        changed = True
                for fname, _, tnames, repr_hidden, _, _ in info.fields:
                    if repr_hidden or fname in rcur:
                        continue
                    for tn in tnames:
                        tkey = index.resolve_class(tn, info.rel)
                        if tkey in index.repr_secrets:
                            s_rel, s_line, s_path = index.primary_secret(tkey, "repr")
                            rcur = {
                                **rcur,
                                fname: (s_rel, s_line, f"{info.name}.{fname}->{s_path}"),
                            }
                            index.repr_secrets[k] = rcur
                            changed = True
                            break

            # Propagate dump secrets (custom __repr__ does NOT hide model_dump/asdict; exclude=True does).
            dcur = index.dump_secrets.get(k, {})
            for base in info.bases:
                bkey = index.resolve_class(base, info.rel)
                for fname, src in index.dump_secrets.get(bkey, {}).items():
                    if fname in dcur:
                        continue
                    if fname in declared and (declared[fname][1] or not declared[fname][2]):
                        continue
                    dcur = {**dcur, fname: src}
                    index.dump_secrets[k] = dcur
                    changed = True
            for fname, _, tnames, _, dump_hidden, _ in info.fields:
                if dump_hidden or fname in dcur:
                    continue
                for tn in tnames:
                    tkey = index.resolve_class(tn, info.rel)
                    if tkey in index.dump_secrets:
                        s_rel, s_line, s_path = index.primary_secret(tkey, "dump")
                        dcur = {**dcur, fname: (s_rel, s_line, f"{info.name}.{fname}->{s_path}")}
                        index.dump_secrets[k] = dcur
                        changed = True
                        break
    return index


def scan_py(
    root: Path, files: list[str] | None = None, *, skip_unshipped: bool = True
) -> list[Finding]:
    """Report logging calls that serialize a whole Pydantic or dataclass model
    carrying an exposed plaintext secret field (CWE-532)."""
    root = Path(root).resolve()
    if files is None:
        rel_files = opengrep.sources(root, {"python"})
    else:
        rel_files = [f for f in files if f.endswith(".py") and not opengrep.is_excluded(f)]
    if skip_unshipped:
        rel_files = [f for f in rel_files if not unshipped(f)]
    if not rel_files:
        return []

    # Phase 0: cheap byte prefilter before any AST parse.
    has_model_hint = False
    class_files: list[str] = []
    log_files: list[str] = []
    for rel in sorted(rel_files):
        data = opengrep.read_source(root / rel, root)
        if data is None:
            continue
        if not has_model_hint and _MODEL_HINT.search(data):
            has_model_hint = True
        if _CLASS_HINT.search(data):
            class_files.append(rel)
        if _LOG_HINT.search(data):
            log_files.append(rel)

    if not has_model_hint or not class_files or not log_files:
        return []

    # Phase 1: index models from class_files only (no ASTs retained).
    index = _build_index(root, class_files)
    if not index.repr_secrets and not index.dump_secrets:
        return []

    # Phase 2: scan log_files one at a time, reading source lines lazily on hits only.
    findings: list[Finding] = []
    seen_sinks: set[tuple[str, int, tuple[str, str]]] = set()
    for rel in log_files:
        data = opengrep.read_source(root / rel, root)
        tree = opengrep.parse_python(data) if data is not None else None
        if tree is None:
            continue
        if rel not in index.imports:
            index.imports[rel] = _imports_in_tree(tree)
            index.modules[rel] = _module_name(rel)
        mod_env: dict[str, tuple[str, str]] = {}
        for stmt in tree.body:
            tgt, mk, has_rhs = _bind_stmt_model(stmt, index, rel, mod_env, {})
            if isinstance(tgt, ast.Name):
                if mk is not None:
                    mod_env[tgt.id] = mk
                elif has_rhs:
                    mod_env.pop(tgt.id, None)
        _scan_stmts(tree.body, index, rel, mod_env, {}, seen_sinks, findings)

    return findings
