"""Java and Kotlin call resolution from syntax trees (tree-sitter-java and
tree-sitter-kotlin): no javac/kotlinc, no Maven/Gradle, and nothing in the
scanned repo is run.

resolve_calls() reads every .java, .kt and .kts file the in-file scan analyzes
(rowan2.opengrep.sources) into one shared index so Java<->Kotlin calls resolve
in a single pass. It returns (edges, tables) in the shape rowan2.crossfile
stitches flows with (matching rowan2.resolve_go and rowan2.resolve_ts).

How each call is resolved:

* Static calls, constructors, Kotlin top-level functions (including *Kt and
  @file:JvmName facades), Kotlin objects/companion objects, and calls on a
  concrete repo class with no repo overrides: how="type-resolved".
* Calls on a repo interface or abstract class with exactly one repo
  implementation (the standard Spring DI pattern: Controller -> FooService ->
  FooServiceImpl): how="type-resolved" (keeps full severity).
* Calls on a repo interface/abstract class with 2+ repo implementations, or on
  a concrete repo class with repo overrides: how="override" to each matching
  impl/override (crossfile caps wide fan-out at MAX_TARGETS).
* Calls on a receiver of unknown type where exactly one repo type defines a
  method of that name and arity: how="name-match".
* Calls into JDK/external/library types keep a qualified callee name (or None)
  with callee_file=None, how="type-resolved". Everything else is "unresolved".

JDK marker interfaces (Runnable, Callable, Serializable, Closeable,
AutoCloseable, Comparable, Iterable, Cloneable) are excluded from reverse
implementation fan-out.

Results are cached outside the repo, keyed on every .java/.kt/.kts file's
digest, resolver hash, and grammar versions.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import re
from dataclasses import astuple, dataclass, field
from pathlib import Path, PurePosixPath

from rowan2 import opengrep
from rowan2.resolve_py import CallEdge, _cache_dir, _order, _save
from rowan2.resolve_ts import _edges, _well_formed
from rowan2.schema import unshipped

CACHE_FORMAT = 2
MAX_DEPTH = 64
MAX_INHERIT = 8
EXTERNAL = "__external__"
RESOLVER = opengrep._source_hash(Path(__file__))

_BARE_CR = re.compile(rb"\r(?!\n)")
_MARKER_INTERFACES = frozenset(
    {
        "Runnable",
        "java.lang.Runnable",
        "Callable",
        "java.util.concurrent.Callable",
        "Serializable",
        "java.io.Serializable",
        "Closeable",
        "java.io.Closeable",
        "AutoCloseable",
        "java.lang.AutoCloseable",
        "Comparable",
        "java.lang.Comparable",
        "Iterable",
        "java.lang.Iterable",
        "Cloneable",
        "java.lang.Cloneable",
        "Any",
        "Object",
        "java.lang.Object",
    }
)
_JAVA_TYPES = frozenset(
    {"class_declaration", "interface_declaration", "record_declaration", "enum_declaration"}
)
_KT_SCOPE_IT = frozenset({"let", "also", "takeIf", "takeUnless"})
_KT_SCOPE_THIS = frozenset({"apply", "run", "with"})
_BUILTIN_SIMPLE = frozenset(
    {
        "String",
        "CharSequence",
        "StringBuilder",
        "StringBuffer",
        "Object",
        "Any",
        "Unit",
        "Void",
        "Boolean",
        "Byte",
        "Short",
        "Int",
        "Integer",
        "Long",
        "Float",
        "Double",
        "Char",
        "Character",
        "Number",
        "BigDecimal",
        "BigInteger",
        "List",
        "ArrayList",
        "LinkedList",
        "MutableList",
        "Set",
        "HashSet",
        "LinkedHashSet",
        "MutableSet",
        "Map",
        "HashMap",
        "LinkedHashMap",
        "ConcurrentHashMap",
        "MutableMap",
        "Collection",
        "Queue",
        "Deque",
        "Stream",
        "Optional",
        "Throwable",
        "Exception",
        "RuntimeException",
        "Error",
        "Runtime",
        "Process",
        "ProcessBuilder",
        "System",
        "Class",
        "ClassLoader",
        "Thread",
        "Runnable",
        "Math",
        "StrictMath",
        "Enum",
        "Record",
        "Iterable",
        "Comparable",
        "AutoCloseable",
        "Cloneable",
        "Appendable",
        "Readable",
        "StackTraceElement",
        "ProcessHandle",
        "Path",
        "File",
        "URI",
        "URL",
        "UUID",
        "Instant",
        "LocalDate",
        "LocalDateTime",
        "Date",
        "byte",
        "short",
        "int",
        "long",
        "float",
        "double",
        "boolean",
        "char",
        "void",
    }
)


class ResolverError(RuntimeError):
    """Raised when tree-sitter-java or tree-sitter-kotlin cannot be loaded."""


def version() -> str:
    """Return 'tree-sitter-java <v>; tree-sitter-kotlin <v>'."""
    parts = []
    for pkg in ("tree-sitter-java", "tree-sitter-kotlin"):
        try:
            ver = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            ver = "unknown"
        parts.append(f"{pkg} {ver}")
    return "; ".join(parts)


def _parsers():
    try:
        import tree_sitter_java
        import tree_sitter_kotlin
        from tree_sitter import Language, Parser
    except ImportError as exc:
        raise ResolverError(f"missing JVM tree-sitter grammar: {exc}") from exc
    try:
        return (
            Parser(Language(tree_sitter_java.language())),
            Parser(Language(tree_sitter_kotlin.language())),
        )
    except Exception as exc:
        raise ResolverError(f"failed to initialize JVM tree-sitter grammar: {exc}") from exc


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _clean_ident(name: str) -> str:
    return name.strip("`")


def _strip_generics(raw: str) -> str:
    """Strip generic type arguments, arrays, and Kotlin nullability markers."""
    out = []
    depth = 0
    for ch in raw.strip():
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    cleaned = "".join(out).strip()
    cleaned = re.sub(r"\[\s*\]", "", cleaned).rstrip("?").strip()
    # Strip trailing annotations/comments or leading "out "/"in " variance
    cleaned = re.sub(r"^(?:in|out)\s+", "", cleaned)
    return cleaned.strip("`")


def _named(node) -> list:
    return [c for c in node.named_children if "comment" not in c.type] if node is not None else []


class _Offsets:
    """Convert byte offsets to 1-based lines and 0-based Unicode code-point columns."""

    def __init__(self, source: bytes):
        self.source = source
        self.starts = [0]
        pos = source.find(b"\n")
        while pos != -1:
            self.starts.append(pos + 1)
            pos = source.find(b"\n", pos + 1)

    def line_col(self, byte_off: int) -> tuple[int, int]:
        lo, hi = 0, len(self.starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.starts[mid] <= byte_off:
                lo = mid
            else:
                hi = mid - 1
        start = self.starts[lo]
        col = len(self.source[start:byte_off].decode("utf-8", "replace"))
        return lo + 1, col


@dataclass
class _Method:
    owner: str
    name: str
    qualname: str
    file: str
    line: int
    params: list[str]
    param_types: list[str]
    min_arity: int
    max_arity: int | None  # None when variadic / vararg
    variadic: bool
    return_type: str | None
    is_static: bool = False
    is_abstract: bool = False
    is_ctor: bool = False
    synthetic: bool = False

    def matches_arity(self, n: int) -> bool:
        if n < self.min_arity:
            return False
        return self.max_arity is None or n <= self.max_arity


@dataclass
class _TypeInfo:
    fqn: str
    pkg: str
    simple: str
    file: str
    line: int
    lang: str  # "java" or "kotlin"
    kind: str  # "class", "interface", "enum", "record", "object"
    is_abstract: bool = False
    is_companion: bool = False
    outer: str | None = None
    super_raw: list[str] = field(default_factory=list)
    supers: list[str] = field(default_factory=list)
    fields: dict[str, str] = field(default_factory=dict)  # field name -> raw type
    field_resolved: dict[str, str | None] = field(default_factory=dict)
    field_order: list[tuple[str, str, bool]] = field(default_factory=list)  # (name, type, is_final)
    methods: dict[str, list[_Method]] = field(default_factory=dict)
    annotations: set[str] = field(default_factory=set)
    companion: str | None = None


@dataclass
class _FileCtx:
    rel: str
    lang: str
    source: bytes
    tree: object
    offsets: _Offsets
    pkg: str = ""
    imports: dict[str, str] = field(default_factory=dict)  # alias/simple -> fqn
    wildcards: list[str] = field(default_factory=list)
    static_imports: dict[str, tuple[str, str]] = field(default_factory=dict)  # name -> (type, mem)
    static_wildcards: list[str] = field(default_factory=list)
    jvm_name: str | None = None
    facade_fqn: str = ""
    top_types: list[str] = field(default_factory=list)
    top_funcs: list[_Method] = field(default_factory=list)


def _java_modifiers(node) -> tuple[set[str], set[str]]:
    """Return (keyword modifiers, annotation simple names) for a Java declaration."""
    keywords: set[str] = set()
    anns: set[str] = set()
    for c in node.children:
        if c.type == "modifiers":
            for m in c.children:
                if m.type in ("marker_annotation", "annotation"):
                    name_node = m.child_by_field_name("name")
                    if name_node is not None:
                        anns.add(_text(name_node).rsplit(".", 1)[-1])
                elif not m.is_named:
                    keywords.add(_text(m))
    return keywords, anns


def _kt_modifiers(node) -> tuple[set[str], set[str]]:
    """Return (keyword modifiers, annotation simple names) for a Kotlin declaration."""
    keywords: set[str] = set()
    anns: set[str] = set()
    for c in node.children:
        if c.type == "modifiers":
            for m in c.children:
                if m.type == "annotation":
                    txt = _text(m).lstrip("@").split("(", 1)[0].rsplit(".", 1)[-1].strip()
                    if txt:
                        anns.add(txt)
                else:
                    keywords.add(_text(m).strip())
    return keywords, anns


def _java_type_text(node) -> str | None:
    if node is None:
        return None
    raw = _strip_generics(_text(node))
    return raw or None


def _java_extract_supertypes(node) -> list[str]:
    out: list[str] = []
    sup = node.child_by_field_name("superclass")
    if sup is not None:
        for c in _named(sup):
            t = _strip_generics(_text(c))
            if t:
                out.append(t)
    for field_name in ("interfaces",):
        ifaces = node.child_by_field_name(field_name)
        if ifaces is not None:
            for c in _named(ifaces):
                if c.type == "type_list":
                    for tnode in _named(c):
                        t = _strip_generics(_text(tnode))
                        if t:
                            out.append(t)
                else:
                    t = _strip_generics(_text(c))
                    if t:
                        out.append(t)
    # Interfaces use extends_interfaces child (not always a field)
    for c in _named(node):
        if c.type in ("extends_interfaces", "super_interfaces"):
            for gc in _named(c):
                if gc.type == "type_list":
                    for tnode in _named(gc):
                        t = _strip_generics(_text(tnode))
                        if t and t not in out:
                            out.append(t)
    return out


def _java_params(params_node) -> tuple[list[str], list[str], bool]:
    names: list[str] = []
    types: list[str] = []
    variadic = False
    if params_node is None:
        return names, types, variadic
    for p in _named(params_node):
        if p.type == "formal_parameter":
            n = p.child_by_field_name("name")
            t = p.child_by_field_name("type")
            names.append(_text(n) if n is not None else "")
            types.append(_java_type_text(t) or "")
        elif p.type == "spread_parameter":
            variadic = True
            t_parts = [c for c in _named(p) if c.type != "variable_declarator"]
            vd = next((c for c in _named(p) if c.type == "variable_declarator"), None)
            n = vd.child_by_field_name("name") if vd is not None else None
            names.append(_text(n) if n is not None else "")
            types.append(_java_type_text(t_parts[0]) if t_parts else "")
    return names, types, variadic


def _kt_param_type(param_node) -> str | None:
    for c in _named(param_node):
        if c.type in ("user_type", "nullable_type", "function_type", "type_identifier"):
            return _strip_generics(_text(c)) or None
    return None


def _kt_params(params_node) -> tuple[list[str], list[str], int, bool]:
    """Return (names, types, min_arity, variadic) for Kotlin parameters."""
    names: list[str] = []
    types: list[str] = []
    min_arity = 0
    variadic = False
    if params_node is None:
        return names, types, min_arity, variadic
    children = list(params_node.children)
    for idx, p in enumerate(children):
        if p.type not in ("parameter", "class_parameter"):
            continue
        p_mods, _ = _kt_modifiers(p)
        is_vararg = "vararg" in p_mods or any(
            c.type == "parameter_modifiers" and "vararg" in _text(c) for c in p.children
        )
        if is_vararg:
            variadic = True
        name_node = next((c for c in _named(p) if c.type == "identifier"), None)
        names.append(_clean_ident(_text(name_node)) if name_node is not None else "")
        types.append(_kt_param_type(p) or "")
        # In tree-sitter-kotlin 1.2+, `= <default>` is a sibling after `parameter`.
        has_default = any(not c.is_named and _text(c) == "=" for c in p.children) or (
            idx + 1 < len(children)
            and not children[idx + 1].is_named
            and _text(children[idx + 1]) == "="
        )
        if not has_default and not is_vararg:
            min_arity += 1
    return names, types, min_arity, variadic


def _cap(name: str) -> str:
    return name[:1].upper() + name[1:] if name else name


def _common_dir_prefix(a: str, b: str) -> int:
    """Count matching leading directory segments between two repo-relative paths."""
    pa = a.split("/")[:-1]
    pb = b.split("/")[:-1]
    n = 0
    for x, y in zip(pa, pb, strict=False):
        if x != y:
            break
        n += 1
    return n


class _Repo:
    def __init__(self, root: Path, files: list[str]):
        self.root = root
        self.files = files
        self.java_parser, self.kt_parser = _parsers()
        self.ctxs: dict[str, _FileCtx] = {}
        self.types: dict[str, _TypeInfo] = {}
        self.types_by_fqn: dict[str, list[_TypeInfo]] = {}
        self.by_simple: dict[str, list[str]] = {}
        self.by_pkg: dict[str, dict[str, str]] = {}  # pkg -> simple -> fqn
        self.pkg_funcs: dict[str, dict[str, list[_Method]]] = {}  # pkg -> name -> [Method]
        self.impls: dict[tuple[str, str], list[_TypeInfo]] = {}  # (file, fqn) -> [sub_info]
        self.methods_by_name: dict[
            str, dict[tuple[str, str], list[_Method]]
        ] = {}  # name -> (file, owner_fqn) -> [Method]
        self._index_all()
        self._synthesize_lombok()
        self._link_hierarchy()
        self._index_methods()

    def _index_all(self) -> None:
        for rel in self.files:
            raw = opengrep.read_source(self.root / rel, self.root)
            if raw is None:
                continue
            source = _BARE_CR.sub(b"\n", raw)
            is_kt = rel.endswith((".kt", ".kts"))
            parser = self.kt_parser if is_kt else self.java_parser
            tree = parser.parse(source)
            ctx = _FileCtx(
                rel=rel,
                lang="kotlin" if is_kt else "java",
                source=source,
                tree=tree,
                offsets=_Offsets(source),
            )
            if is_kt:
                self._index_kt_file(ctx)
            else:
                self._index_java_file(ctx)
            self.ctxs[rel] = ctx

    def _register_type(self, info: _TypeInfo) -> None:
        self.types.setdefault(info.fqn, info)
        self.types_by_fqn.setdefault(info.fqn, []).append(info)
        fqns = self.by_simple.setdefault(info.simple, [])
        if info.fqn not in fqns:
            fqns.append(info.fqn)
        if info.outer is None:
            self.by_pkg.setdefault(info.pkg, {}).setdefault(info.simple, info.fqn)

    def get_type(self, fqn: str, caller_rel: str | None = None) -> _TypeInfo | None:
        """Return the _TypeInfo for fqn, preferring the closest module to caller_rel."""
        cands = self.types_by_fqn.get(fqn)
        if not cands:
            return None
        if len(cands) == 1 or caller_rel is None:
            return cands[0]
        caller_prod = not unshipped(caller_rel)
        return max(
            cands,
            key=lambda info: (
                info.file == caller_rel,
                (not unshipped(info.file)) if caller_prod else True,
                _common_dir_prefix(caller_rel, info.file),
            ),
        )

    def _add_method(self, info: _TypeInfo, m: _Method) -> None:
        info.methods.setdefault(m.name, []).append(m)

    def _index_java_file(self, ctx: _FileCtx) -> None:
        root = ctx.tree.root_node
        for node in _named(root):
            if node.type == "package_declaration":
                for c in _named(node):
                    if c.type in ("scoped_identifier", "identifier"):
                        ctx.pkg = _text(c)
                        break
            elif node.type == "import_declaration":
                is_static = any(not c.is_named and _text(c) == "static" for c in node.children)
                is_wild = any(c.type == "asterisk" for c in node.children)
                target = next(
                    (c for c in _named(node) if c.type in ("scoped_identifier", "identifier")),
                    None,
                )
                if target is None:
                    continue
                fqn = _text(target)
                if is_static:
                    if is_wild:
                        ctx.static_wildcards.append(fqn)
                    elif "." in fqn:
                        cls_fqn, mem = fqn.rsplit(".", 1)
                        ctx.static_imports[mem] = (cls_fqn, mem)
                elif is_wild:
                    ctx.wildcards.append(fqn)
                else:
                    ctx.imports[fqn.rsplit(".", 1)[-1]] = fqn
            elif node.type in _JAVA_TYPES:
                self._index_java_type(ctx, node, outer=None)

    def _index_java_type(self, ctx: _FileCtx, node, outer: str | None) -> _TypeInfo | None:
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return None
        simple = _text(name_node)
        if outer is not None:
            fqn = f"{outer}.{simple}"
        else:
            fqn = f"{ctx.pkg}.{simple}" if ctx.pkg else simple
        kw, anns = _java_modifiers(node)
        kind_map = {
            "class_declaration": "class",
            "interface_declaration": "interface",
            "record_declaration": "record",
            "enum_declaration": "enum",
        }
        kind = kind_map[node.type]
        info = _TypeInfo(
            fqn=fqn,
            pkg=ctx.pkg,
            simple=simple,
            file=ctx.rel,
            line=node.start_point[0] + 1,
            lang="java",
            kind=kind,
            is_abstract=kind == "interface" or "abstract" in kw,
            outer=outer,
            super_raw=_java_extract_supertypes(node),
            annotations=anns,
        )
        self._register_type(info)
        if outer is None:
            ctx.top_types.append(fqn)

        # Java record components -> fields + canonical ctor + accessor methods
        if kind == "record":
            params_node = node.child_by_field_name("parameters")
            pnames, ptypes, variadic = _java_params(params_node)
            for pn, pt in zip(pnames, ptypes, strict=True):
                if pn:
                    info.fields[pn] = pt
                    info.field_order.append((pn, pt, True))
                    self._add_method(
                        info,
                        _Method(
                            owner=fqn,
                            name=pn,
                            qualname=f"{fqn}.{pn}",
                            file=ctx.rel,
                            line=info.line,
                            params=[],
                            param_types=[],
                            min_arity=0,
                            max_arity=0,
                            variadic=False,
                            return_type=pt or None,
                            synthetic=True,
                        ),
                    )
            self._add_method(
                info,
                _Method(
                    owner=fqn,
                    name="<init>",
                    qualname=f"{fqn}.<init>",
                    file=ctx.rel,
                    line=info.line,
                    params=pnames,
                    param_types=ptypes,
                    min_arity=len(pnames) - (1 if variadic else 0),
                    max_arity=None if variadic else len(pnames),
                    variadic=variadic,
                    return_type=fqn,
                    is_ctor=True,
                    synthetic=True,
                ),
            )

        body = node.child_by_field_name("body")
        if body is None:
            return info
        for member in _named(body):
            if member.type == "field_declaration":
                fkw, _ = _java_modifiers(member)
                ftype = _java_type_text(member.child_by_field_name("type")) or ""
                for decl in _named(member):
                    if decl.type == "variable_declarator":
                        dn = decl.child_by_field_name("name")
                        if dn is not None:
                            fname = _text(dn)
                            info.fields[fname] = ftype
                            info.field_order.append((fname, ftype, "final" in fkw))
            elif member.type == "constructor_declaration":
                pnames, ptypes, variadic = _java_params(member.child_by_field_name("parameters"))
                self._add_method(
                    info,
                    _Method(
                        owner=fqn,
                        name="<init>",
                        qualname=f"{fqn}.<init>",
                        file=ctx.rel,
                        line=member.start_point[0] + 1,
                        params=pnames,
                        param_types=ptypes,
                        min_arity=len(pnames) - (1 if variadic else 0),
                        max_arity=None if variadic else len(pnames),
                        variadic=variadic,
                        return_type=fqn,
                        is_ctor=True,
                    ),
                )
            elif member.type == "method_declaration":
                mname_node = member.child_by_field_name("name")
                if mname_node is None:
                    continue
                mname = _text(mname_node)
                mkw, _ = _java_modifiers(member)
                mbody = member.child_by_field_name("body")
                pnames, ptypes, variadic = _java_params(member.child_by_field_name("parameters"))
                ret = _java_type_text(member.child_by_field_name("type"))
                if ret == "void":
                    ret = None
                self._add_method(
                    info,
                    _Method(
                        owner=fqn,
                        name=mname,
                        qualname=f"{fqn}.{mname}",
                        file=ctx.rel,
                        line=member.start_point[0] + 1,
                        params=pnames,
                        param_types=ptypes,
                        min_arity=len(pnames) - (1 if variadic else 0),
                        max_arity=None if variadic else len(pnames),
                        variadic=variadic,
                        return_type=ret,
                        is_static="static" in mkw,
                        is_abstract="abstract" in mkw or (kind == "interface" and mbody is None),
                    ),
                )
            elif member.type in _JAVA_TYPES:
                self._index_java_type(ctx, member, outer=fqn)
        return info

    def _index_kt_file(self, ctx: _FileCtx) -> None:
        root = ctx.tree.root_node
        for node in _named(root):
            if node.type == "file_annotation":
                txt = _text(node)
                m = re.search(r'JvmName\s*\(\s*"([^"]+)"\s*\)', txt)
                if m:
                    ctx.jvm_name = m.group(1)
            elif node.type == "package_header":
                qid = next((c for c in _named(node) if c.type == "qualified_identifier"), None)
                if qid is not None:
                    ctx.pkg = _text(qid)
            elif node.type == "import":
                txt = _text(node)
                qid = next((c for c in _named(node) if c.type == "qualified_identifier"), None)
                if qid is None:
                    continue
                fqn = _text(qid)
                if re.search(r"\.\s*\*\s*$", txt):
                    ctx.wildcards.append(fqn)
                else:
                    # Check `as Alias`
                    ids = [c for c in _named(node) if c.type == "identifier"]
                    alias = _clean_ident(_text(ids[-1])) if ids else fqn.rsplit(".", 1)[-1]
                    ctx.imports[alias] = fqn

        stem = PurePosixPath(ctx.rel).stem
        facade_simple = ctx.jvm_name or f"{_cap(stem)}Kt"
        ctx.facade_fqn = f"{ctx.pkg}.{facade_simple}" if ctx.pkg else facade_simple

        for node in _named(root):
            if node.type in ("class_declaration", "object_declaration"):
                self._index_kt_type(ctx, node, outer=None)
            elif node.type == "function_declaration":
                self._index_kt_top_func(ctx, node)

    def _ensure_facade(self, ctx: _FileCtx) -> _TypeInfo:
        existing = self.get_type(ctx.facade_fqn, ctx.rel)
        if existing is None or existing.file != ctx.rel:
            simple = ctx.facade_fqn.rsplit(".", 1)[-1]
            info = _TypeInfo(
                fqn=ctx.facade_fqn,
                pkg=ctx.pkg,
                simple=simple,
                file=ctx.rel,
                line=1,
                lang="kotlin",
                kind="object",
            )
            self._register_type(info)
            return info
        return existing

    def _index_kt_top_func(self, ctx: _FileCtx, node) -> None:
        m = self._build_kt_method(ctx, ctx.facade_fqn, node, is_static=True)
        if m is None:
            return
        facade = self._ensure_facade(ctx)
        self._add_method(facade, m)
        ctx.top_funcs.append(m)
        self.pkg_funcs.setdefault(ctx.pkg, {}).setdefault(m.name, []).append(m)

    def _build_kt_method(
        self, ctx: _FileCtx, owner: str, node, is_static: bool = False
    ) -> _Method | None:
        name_node = node.child_by_field_name("name") or next(
            (c for c in _named(node) if c.type == "identifier"), None
        )
        if name_node is None:
            return None
        mname = _clean_ident(_text(name_node))
        mkw, _ = _kt_modifiers(node)
        params_node = next((c for c in _named(node) if c.type == "function_value_parameters"), None)
        pnames, ptypes, min_arity, variadic = _kt_params(params_node)
        # Explicit return type appears after function_value_parameters and before function_body
        ret: str | None = None
        seen_params = False
        for c in _named(node):
            if c.type == "function_value_parameters":
                seen_params = True
                continue
            if c.type == "function_body":
                break
            if seen_params and c.type in ("user_type", "nullable_type", "type_identifier"):
                cand = _strip_generics(_text(c))
                ret = None if cand in ("", "Unit") else cand
                break
        has_body = any(c.type == "function_body" for c in _named(node))
        return _Method(
            owner=owner,
            name=mname,
            qualname=f"{owner}.{mname}",
            file=ctx.rel,
            line=node.start_point[0] + 1,
            params=pnames,
            param_types=ptypes,
            min_arity=min_arity,
            max_arity=None if variadic else len(pnames),
            variadic=variadic,
            return_type=ret,
            is_static=is_static,
            is_abstract="abstract" in mkw or not has_body,
        )

    def _index_kt_type(self, ctx: _FileCtx, node, outer: str | None) -> _TypeInfo | None:
        name_node = node.child_by_field_name("name") or next(
            (c for c in _named(node) if c.type == "identifier"), None
        )
        if name_node is None:
            return None
        simple = _clean_ident(_text(name_node))
        fqn = f"{outer}.{simple}" if outer else (f"{ctx.pkg}.{simple}" if ctx.pkg else simple)
        kw, anns = _kt_modifiers(node)
        is_iface = any(not c.is_named and _text(c) == "interface" for c in node.children)
        is_obj = node.type == "object_declaration"
        kind = "interface" if is_iface else ("object" if is_obj else "class")
        supers: list[str] = []
        deleg = next((c for c in _named(node) if c.type == "delegation_specifiers"), None)
        if deleg is not None:
            for spec in _named(deleg):
                for sc in _named(spec):
                    if sc.type == "constructor_invocation":
                        ut = next((x for x in _named(sc) if x.type == "user_type"), None)
                        if ut is not None:
                            supers.append(_strip_generics(_text(ut)))
                    elif sc.type == "user_type":
                        supers.append(_strip_generics(_text(sc)))

        info = _TypeInfo(
            fqn=fqn,
            pkg=ctx.pkg,
            simple=simple,
            file=ctx.rel,
            line=node.start_point[0] + 1,
            lang="kotlin",
            kind=kind,
            is_abstract=is_iface or "abstract" in kw,
            outer=outer,
            super_raw=[s for s in supers if s],
            annotations=anns,
        )
        self._register_type(info)
        if outer is None:
            ctx.top_types.append(fqn)

        # Primary constructor parameters (val/var become fields)
        prim = next((c for c in _named(node) if c.type == "primary_constructor"), None)
        if prim is not None:
            cparams = next((c for c in _named(prim) if c.type == "class_parameters"), None)
            pnames, ptypes, min_arity, variadic = _kt_params(cparams)
            if cparams is not None:
                for p in _named(cparams):
                    if p.type != "class_parameter":
                        continue
                    is_prop = any(not c.is_named and _text(c) in ("val", "var") for c in p.children)
                    if is_prop:
                        pn_node = next((c for c in _named(p) if c.type == "identifier"), None)
                        pt = _kt_param_type(p) or ""
                        if pn_node is not None:
                            pn = _clean_ident(_text(pn_node))
                            info.fields[pn] = pt
                            info.field_order.append((pn, pt, True))
            self._add_method(
                info,
                _Method(
                    owner=fqn,
                    name="<init>",
                    qualname=f"{fqn}.<init>",
                    file=ctx.rel,
                    line=prim.start_point[0] + 1,
                    params=pnames,
                    param_types=ptypes,
                    min_arity=min_arity,
                    max_arity=None if variadic else len(pnames),
                    variadic=variadic,
                    return_type=fqn,
                    is_ctor=True,
                ),
            )

        body = next((c for c in _named(node) if c.type == "class_body"), None)
        if body is None:
            return info
        for member in _named(body):
            if member.type == "function_declaration":
                m = self._build_kt_method(ctx, fqn, member, is_static=is_obj)
                if m is not None:
                    self._add_method(info, m)
            elif member.type == "secondary_constructor":
                params_node = next(
                    (c for c in _named(member) if c.type == "function_value_parameters"), None
                )
                pnames, ptypes, min_arity, variadic = _kt_params(params_node)
                self._add_method(
                    info,
                    _Method(
                        owner=fqn,
                        name="<init>",
                        qualname=f"{fqn}.<init>",
                        file=ctx.rel,
                        line=member.start_point[0] + 1,
                        params=pnames,
                        param_types=ptypes,
                        min_arity=min_arity,
                        max_arity=None if variadic else len(pnames),
                        variadic=variadic,
                        return_type=fqn,
                        is_ctor=True,
                    ),
                )
            elif member.type == "property_declaration":
                vd = next((c for c in _named(member) if c.type == "variable_declaration"), None)
                if vd is not None:
                    pn_node = next((c for c in _named(vd) if c.type == "identifier"), None)
                    pt = _kt_param_type(vd) or ""
                    if pn_node is not None:
                        pn = _clean_ident(_text(pn_node))
                        info.fields[pn] = pt
                        info.field_order.append((pn, pt, False))
            elif member.type == "companion_object":
                cname_node = next((c for c in _named(member) if c.type == "identifier"), None)
                csimple = _clean_ident(_text(cname_node)) if cname_node is not None else "Companion"
                cfqn = f"{fqn}.{csimple}"
                cinfo = _TypeInfo(
                    fqn=cfqn,
                    pkg=ctx.pkg,
                    simple=csimple,
                    file=ctx.rel,
                    line=member.start_point[0] + 1,
                    lang="kotlin",
                    kind="object",
                    is_companion=True,
                    outer=fqn,
                )
                self._register_type(cinfo)
                info.companion = cfqn
                cbody = next((c for c in _named(member) if c.type == "class_body"), None)
                if cbody is not None:
                    for cm in _named(cbody):
                        if cm.type == "function_declaration":
                            m = self._build_kt_method(ctx, cfqn, cm, is_static=True)
                            if m is not None:
                                self._add_method(cinfo, m)
                                self._add_method(info, m)
            elif member.type in ("class_declaration", "object_declaration"):
                self._index_kt_type(ctx, member, outer=fqn)
        return info

    def _synthesize_lombok(self) -> None:
        snapshot = [info for infos in self.types_by_fqn.values() for info in infos]
        for info in snapshot:
            if info.lang != "java":
                continue
            anns = info.annotations
            if "NoArgsConstructor" in anns and not any(
                m.min_arity == 0 for m in info.methods.get("<init>", ())
            ):
                self._add_method(
                    info,
                    _Method(
                        owner=info.fqn,
                        name="<init>",
                        qualname=f"{info.fqn}.<init>",
                        file=info.file,
                        line=info.line,
                        params=[],
                        param_types=[],
                        min_arity=0,
                        max_arity=0,
                        variadic=False,
                        return_type=info.fqn,
                        is_ctor=True,
                        synthetic=True,
                    ),
                )
            if "AllArgsConstructor" in anns:
                pnames = [fn for fn, _, _ in info.field_order]
                ptypes = [ft for _, ft, _ in info.field_order]
                self._add_method(
                    info,
                    _Method(
                        owner=info.fqn,
                        name="<init>",
                        qualname=f"{info.fqn}.<init>",
                        file=info.file,
                        line=info.line,
                        params=pnames,
                        param_types=ptypes,
                        min_arity=len(pnames),
                        max_arity=len(pnames),
                        variadic=False,
                        return_type=info.fqn,
                        is_ctor=True,
                        synthetic=True,
                    ),
                )
            if "RequiredArgsConstructor" in anns:
                req = [(fn, ft) for fn, ft, is_final in info.field_order if is_final]
                pnames = [fn for fn, _ in req]
                ptypes = [ft for _, ft in req]
                self._add_method(
                    info,
                    _Method(
                        owner=info.fqn,
                        name="<init>",
                        qualname=f"{info.fqn}.<init>",
                        file=info.file,
                        line=info.line,
                        params=pnames,
                        param_types=ptypes,
                        min_arity=len(pnames),
                        max_arity=len(pnames),
                        variadic=False,
                        return_type=info.fqn,
                        is_ctor=True,
                        synthetic=True,
                    ),
                )
            want_getter = bool(anns & {"Data", "Value", "Getter"})
            want_setter = bool(anns & {"Data", "Setter"})
            for fn, ft, _ in info.field_order:
                if want_getter:
                    prefix = "is" if ft in ("boolean", "Boolean") else "get"
                    gname = f"{prefix}{_cap(fn)}"
                    if gname not in info.methods:
                        self._add_method(
                            info,
                            _Method(
                                owner=info.fqn,
                                name=gname,
                                qualname=f"{info.fqn}.{gname}",
                                file=info.file,
                                line=info.line,
                                params=[],
                                param_types=[],
                                min_arity=0,
                                max_arity=0,
                                variadic=False,
                                return_type=ft or None,
                                synthetic=True,
                            ),
                        )
                if want_setter:
                    sname = f"set{_cap(fn)}"
                    if sname not in info.methods:
                        self._add_method(
                            info,
                            _Method(
                                owner=info.fqn,
                                name=sname,
                                qualname=f"{info.fqn}.{sname}",
                                file=info.file,
                                line=info.line,
                                params=[fn],
                                param_types=[ft],
                                min_arity=1,
                                max_arity=1,
                                variadic=False,
                                return_type=None,
                                synthetic=True,
                            ),
                        )
            if anns & {"Builder", "SuperBuilder"}:
                bfqn = f"{info.fqn}.{info.simple}Builder"
                existing_b = self.get_type(bfqn, info.file)
                if existing_b is None or existing_b.file != info.file:
                    binfo = _TypeInfo(
                        fqn=bfqn,
                        pkg=info.pkg,
                        simple=f"{info.simple}Builder",
                        file=info.file,
                        line=info.line,
                        lang="java",
                        kind="class",
                        outer=info.fqn,
                    )
                    self._register_type(binfo)
                    for fn, ft, _ in info.field_order:
                        self._add_method(
                            binfo,
                            _Method(
                                owner=bfqn,
                                name=fn,
                                qualname=f"{bfqn}.{fn}",
                                file=info.file,
                                line=info.line,
                                params=[fn],
                                param_types=[ft],
                                min_arity=1,
                                max_arity=1,
                                variadic=False,
                                return_type=bfqn,
                                synthetic=True,
                            ),
                        )
                    self._add_method(
                        binfo,
                        _Method(
                            owner=bfqn,
                            name="build",
                            qualname=f"{bfqn}.build",
                            file=info.file,
                            line=info.line,
                            params=[],
                            param_types=[],
                            min_arity=0,
                            max_arity=0,
                            variadic=False,
                            return_type=info.fqn,
                            synthetic=True,
                        ),
                    )
                self._add_method(
                    info,
                    _Method(
                        owner=info.fqn,
                        name="builder",
                        qualname=f"{info.fqn}.builder",
                        file=info.file,
                        line=info.line,
                        params=[],
                        param_types=[],
                        min_arity=0,
                        max_arity=0,
                        variadic=False,
                        return_type=bfqn,
                        is_static=True,
                        synthetic=True,
                    ),
                )

    def resolve_type_name(
        self, raw: str | None, ctx: _FileCtx, owner: _TypeInfo | None = None
    ) -> str | None:
        if not raw:
            return None
        name = _strip_generics(raw)
        if not name:
            return None
        if name in self.types:
            return name
        if name in _BUILTIN_SIMPLE:
            return EXTERNAL
        # Enclosing class chain for nested/inner types
        cur = owner
        while cur is not None:
            cand = f"{cur.fqn}.{name}"
            if cand in self.types:
                return cand
            cur = self.get_type(cur.outer, ctx.rel) if cur.outer else None
        # Explicit import (exact or prefix for nested import Foo.Inner)
        head = name.split(".", 1)[0]
        if head in ctx.imports:
            base = ctx.imports[head]
            full = f"{base}.{name.split('.', 1)[1]}" if "." in name else base
            return full if full in self.types else EXTERNAL
        # Same package
        same = self.by_pkg.get(ctx.pkg, {})
        if head in same:
            base = same[head]
            full = f"{base}.{name.split('.', 1)[1]}" if "." in name else base
            return full if full in self.types else EXTERNAL
        # Wildcard imports
        for w in ctx.wildcards:
            cand = f"{w}.{name}"
            if cand in self.types:
                return cand
        # Dotted FQN referencing a repo type
        if "." in name:
            return EXTERNAL
        return None

    def _link_hierarchy(self) -> None:
        for infos in self.types_by_fqn.values():
            for info in infos:
                ctx = self.ctxs.get(info.file)
                if ctx is None:
                    continue
                outer = self.get_type(info.outer, info.file) if info.outer else None
                for raw in info.super_raw:
                    if raw in _MARKER_INTERFACES:
                        continue
                    target = self.resolve_type_name(raw, ctx, outer)
                    if target and target != EXTERNAL and target != info.fqn:
                        info.supers.append(target)
                        target_info = self.get_type(target, info.file)
                        if target_info is not None:
                            key = (target_info.file, target_info.fqn)
                            impl_list = self.impls.setdefault(key, [])
                            if not any(
                                x.file == info.file and x.fqn == info.fqn for x in impl_list
                            ):
                                impl_list.append(info)
                for fn, ft in info.fields.items():
                    info.field_resolved[fn] = self.resolve_type_name(ft, ctx, info)

    def _index_methods(self) -> None:
        for infos in self.types_by_fqn.values():
            for info in infos:
                for mname, mlist in info.methods.items():
                    self.methods_by_name.setdefault(mname, {})[(info.file, info.fqn)] = mlist

    def all_subtypes(self, info: _TypeInfo) -> list[_TypeInfo]:
        seen: list[_TypeInfo] = []
        queue = list(self.impls.get((info.file, info.fqn), ()))
        visited = {(info.file, info.fqn)}
        steps = 0
        while queue and steps < 256:
            sub = queue.pop(0)
            steps += 1
            sub_key = (sub.file, sub.fqn)
            if sub_key in visited:
                continue
            visited.add(sub_key)
            seen.append(sub)
            queue.extend(self.impls.get(sub_key, ()))
        return seen

    def lookup_on_type(
        self, fqn: str, name: str, arity: int, caller_rel: str | None = None
    ) -> tuple[list[_Method], str]:
        """Return (matching_methods, how) on a known repo type."""
        info = self.get_type(fqn, caller_rel)
        if info is None:
            return [], "unresolved"

        # 1. Search own type and supertypes
        own_hits: list[_Method] = []
        visited: set[tuple[str, str]] = set()
        queue = [(info, 0)]
        while queue:
            cur, depth = queue.pop(0)
            cur_key = (cur.file, cur.fqn)
            if cur_key in visited or depth > MAX_INHERIT:
                continue
            visited.add(cur_key)
            cands = [m for m in cur.methods.get(name, ()) if m.matches_arity(arity)]
            if cands:
                own_hits = cands
                break
            for sup in cur.supers:
                sup_info = self.get_type(sup, cur.file)
                if sup_info is not None:
                    queue.append((sup_info, depth + 1))

        # 2. Check concrete subtypes/implementations (for interfaces, abstract, overrides)
        concrete_impl_hits: list[_Method] = []
        for sub in self.all_subtypes(info):
            sub_cands = [
                m for m in sub.methods.get(name, ()) if m.matches_arity(arity) and not m.is_abstract
            ]
            concrete_impl_hits.extend(sub_cands)

        if info.is_abstract or info.kind == "interface":
            if concrete_impl_hits:
                impl_owners = {(m.file, m.owner) for m in concrete_impl_hits}
                how = "type-resolved" if len(impl_owners) == 1 else "override"
                return concrete_impl_hits, how
            return own_hits, "type-resolved" if own_hits else "unresolved"

        if concrete_impl_hits:
            return [*own_hits, *concrete_impl_hits], "override"
        if own_hits:
            return own_hits, "type-resolved"
        return [], "unresolved"

    def lookup_by_name(
        self, name: str, arity: int, caller_rel: str | None = None
    ) -> tuple[list[_Method], str]:
        by_owner = self.methods_by_name.get(name)
        if not by_owner:
            return [], "unresolved"
        matched: dict[tuple[str, str], list[_Method]] = {}
        for owner_key, mlist in by_owner.items():
            hits = [m for m in mlist if m.matches_arity(arity)]
            if hits:
                matched[owner_key] = hits
        fqns = {fqn for _file, fqn in matched}
        if len(fqns) == 1:
            only_fqn = next(iter(fqns))
            preferred = self.get_type(only_fqn, caller_rel)
            if preferred is not None and (preferred.file, preferred.fqn) in matched:
                return matched[(preferred.file, preferred.fqn)], "name-match"
            return next(iter(matched.values())), "name-match"
        return [], "unresolved"


class _Emitter:
    def __init__(self, repo: _Repo, ctx: _FileCtx):
        self.repo = repo
        self.ctx = ctx
        self.edges: list[CallEdge] = []
        self.table: dict = {
            "file": ctx.rel,
            "funcs": [],
            "params": [],
            "variadic": [],
            "calls": [],
            "call_keywords": [],
            "returns": [],
            "spans": [],
            "stores": [],
            "tools": [],
        }

    def run(self) -> tuple[dict, list[CallEdge]]:
        root = self.ctx.tree.root_node
        if self.ctx.lang == "java":
            for node in _named(root):
                if node.type in _JAVA_TYPES:
                    self._emit_java_type(node, outer=None)
        else:
            for node in _named(root):
                if node.type in ("class_declaration", "object_declaration"):
                    self._emit_kt_type(node, outer=None)
                elif node.type == "function_declaration":
                    m = next(
                        (x for x in self.ctx.top_funcs if x.line == node.start_point[0] + 1),
                        None,
                    )
                    if m is not None:
                        self._emit_kt_func(node, m, owner=None)
        return self.table, self.edges

    def _add_func(self, m: _Method, body_node, param_nodes: list, cls_fqn: str | None) -> None:
        self.table["funcs"].append([m.qualname, m.name, m.line, cls_fqn, m.params])
        self.table["spans"].append([body_node.start_byte, body_node.end_byte, m.qualname])
        for pnode, pname in zip(param_nodes, m.params, strict=False):
            if pname:
                self.table["params"].append([pnode.start_byte, m.qualname, pname])
        if m.variadic and m.params and m.params[-1]:
            self.table["variadic"].append([m.qualname, m.params[-1]])

    def _edge(self, caller: str, byte_off: int, target: _Method | None, how: str, fqn: str | None):
        line, col = self.ctx.offsets.line_col(byte_off)
        if target is not None:
            callee_file = None if target.synthetic else target.file
            callee_line = None if target.synthetic else target.line
            self.edges.append(
                CallEdge(
                    caller,
                    self.ctx.rel,
                    line,
                    col,
                    target.qualname,
                    callee_file,
                    callee_line,
                    how,
                )
            )
        else:
            self.edges.append(CallEdge(caller, self.ctx.rel, line, col, fqn, None, None, how))

    # ------------------------------------------------------------------
    # Java emission
    # ------------------------------------------------------------------

    def _emit_java_type(self, node, outer: str | None) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return
        simple = _text(name_node)
        fqn = (
            f"{outer}.{simple}"
            if outer
            else (f"{self.ctx.pkg}.{simple}" if self.ctx.pkg else simple)
        )
        info = self.repo.get_type(fqn, self.ctx.rel)
        body = node.child_by_field_name("body")
        if info is None or body is None:
            return
        for member in _named(body):
            if member.type in ("method_declaration", "constructor_declaration"):
                mname = (
                    "<init>"
                    if member.type == "constructor_declaration"
                    else _text(member.child_by_field_name("name"))
                )
                line = member.start_point[0] + 1
                m = next(
                    (x for x in info.methods.get(mname, ()) if x.line == line and not x.synthetic),
                    None,
                )
                mbody = member.child_by_field_name("body")
                if m is None or mbody is None:
                    continue
                pnodes = []
                for p in _named(member.child_by_field_name("parameters")):
                    if p.type == "formal_parameter":
                        pnodes.append(p.child_by_field_name("name") or p)
                    elif p.type == "spread_parameter":
                        vd = next((c for c in _named(p) if c.type == "variable_declarator"), None)
                        pnodes.append(
                            (vd.child_by_field_name("name") if vd is not None else None) or p
                        )
                    else:
                        pnodes.append(p)
                self._add_func(m, mbody, pnodes, fqn)
                env: dict[str, str | None] = {}
                for pn, pt in zip(m.params, m.param_types, strict=True):
                    if pn:
                        env[pn] = self.repo.resolve_type_name(pt, self.ctx, info)
                self._walk_java(mbody, m.qualname, info, env, depth=0)
            elif member.type in _JAVA_TYPES:
                self._emit_java_type(member, outer=fqn)

    def _java_expr_type(
        self, node, owner: _TypeInfo | None, env: dict[str, str | None], depth: int
    ) -> str | None:
        if node is None or depth > MAX_DEPTH:
            return None
        kind = node.type
        if kind == "parenthesized_expression":
            inner = _named(node)
            return self._java_expr_type(inner[0], owner, env, depth + 1) if inner else None
        if kind == "this":
            return owner.fqn if owner else None
        if kind == "super" and owner and owner.supers:
            return owner.supers[0]
        if kind == "identifier":
            name = _text(node)
            if name in env:
                return env[name]
            if owner is not None:
                if name in owner.field_resolved:
                    return owner.field_resolved[name]
                for sup in owner.supers:
                    sinfo = self.repo.get_type(sup, self.ctx.rel)
                    if sinfo and name in sinfo.field_resolved:
                        return sinfo.field_resolved[name]
            return self.repo.resolve_type_name(name, self.ctx, owner)
        if kind == "field_access":
            obj = node.child_by_field_name("object")
            field_node = node.child_by_field_name("field")
            if obj is not None and field_node is not None:
                otype = self._java_expr_type(obj, owner, env, depth + 1)
                if otype == EXTERNAL:
                    return EXTERNAL
                oinfo = self.repo.get_type(otype, self.ctx.rel) if otype else None
                if oinfo is not None:
                    return oinfo.field_resolved.get(_text(field_node))
        if kind == "object_creation_expression":
            tnode = node.child_by_field_name("type")
            return self.repo.resolve_type_name(_java_type_text(tnode), self.ctx, owner)
        if kind == "cast_expression":
            return self.repo.resolve_type_name(
                _java_type_text(node.child_by_field_name("type")), self.ctx, owner
            )
        if kind == "method_invocation":
            mname_node = node.child_by_field_name("name")
            if mname_node is None:
                return None
            mname = _text(mname_node)
            args = _named(node.child_by_field_name("arguments"))
            obj = node.child_by_field_name("object")
            rtype = (
                self._java_expr_type(obj, owner, env, depth + 1)
                if obj is not None
                else (owner.fqn if owner else None)
            )
            if rtype == EXTERNAL:
                return EXTERNAL
            if rtype and rtype != EXTERNAL:
                hits, _ = self.repo.lookup_on_type(rtype, mname, len(args), self.ctx.rel)
                if hits and hits[0].return_type:
                    return self.repo.resolve_type_name(
                        hits[0].return_type,
                        self.repo.ctxs[hits[0].file],
                        self.repo.get_type(hits[0].owner, hits[0].file),
                    )
        return None

    def _walk_java(
        self, node, caller: str, owner: _TypeInfo | None, env: dict[str, str | None], depth: int
    ) -> None:
        if depth > MAX_DEPTH:
            return
        kind = node.type
        if kind == "local_variable_declaration":
            raw_type = _java_type_text(node.child_by_field_name("type"))
            for decl in _named(node):
                if decl.type == "variable_declarator":
                    val = decl.child_by_field_name("value")
                    if val is not None:
                        self._walk_java(val, caller, owner, env, depth + 1)
                    dn = decl.child_by_field_name("name")
                    if dn is not None:
                        if raw_type == "var":
                            env[_text(dn)] = self._java_expr_type(val, owner, env, depth + 1)
                        else:
                            env[_text(dn)] = self.repo.resolve_type_name(raw_type, self.ctx, owner)
            return
        if kind == "enhanced_for_statement":
            raw_type = _java_type_text(node.child_by_field_name("type"))
            name_node = node.child_by_field_name("name")
            sub_env = dict(env)
            if name_node is not None and raw_type != "var":
                sub_env[_text(name_node)] = self.repo.resolve_type_name(raw_type, self.ctx, owner)
            for c in _named(node):
                self._walk_java(c, caller, owner, sub_env, depth + 1)
            return
        if kind == "instanceof_expression":
            name_node = node.child_by_field_name("name")
            right = node.child_by_field_name("right")
            if name_node is not None and right is not None:
                env[_text(name_node)] = self.repo.resolve_type_name(
                    _java_type_text(right), self.ctx, owner
                )
        if kind == "return_statement":
            vals = _named(node)
            if vals:
                self.table["returns"].append([vals[0].start_byte, vals[0].end_byte, caller])
        if kind == "method_invocation":
            self._emit_java_call(node, caller, owner, env, depth)
        elif kind == "object_creation_expression":
            self._emit_java_new(node, caller, owner, env, depth)
        elif kind == "method_reference":
            self._emit_java_mref(node, caller, owner, env, depth)
        for c in _named(node):
            self._walk_java(c, caller, owner, env, depth + 1)

    def _emit_java_call(
        self, node, caller: str, owner: _TypeInfo | None, env: dict[str, str | None], depth: int
    ) -> None:
        mname_node = node.child_by_field_name("name")
        if mname_node is None:
            return
        mname = _text(mname_node)
        obj = node.child_by_field_name("object")
        args_node = node.child_by_field_name("arguments")
        args = _named(args_node)
        line, col = self.ctx.offsets.line_col(mname_node.start_byte)
        self.table["calls"].append(
            [
                node.start_byte,
                node.end_byte,
                line,
                col,
                mname,
                _text(obj) if obj is not None else None,
                [[a.start_byte, a.end_byte] for a in args],
                False,
            ]
        )
        # Resolve target
        rtype: str | None = None
        if obj is not None:
            obj_txt = _text(obj)
            # Static call on class name?
            static_type = self.repo.resolve_type_name(obj_txt, self.ctx, owner)
            if (
                static_type
                and static_type != EXTERNAL
                and obj_txt not in env
                and (owner is None or obj_txt not in owner.fields)
            ):
                rtype = static_type
            else:
                rtype = self._java_expr_type(obj, owner, env, depth + 1)
        else:
            # Unqualified call: check enclosing class hierarchy, then static imports
            if owner is not None:
                hits, how = self.repo.lookup_on_type(owner.fqn, mname, len(args), self.ctx.rel)
                if hits:
                    for h in hits:
                        self._edge(caller, mname_node.start_byte, h, how, None)
                    return
            if mname in self.ctx.static_imports:
                cls_fqn, mem = self.ctx.static_imports[mname]
                resolved_cls = self.repo.resolve_type_name(cls_fqn, self.ctx, owner)
                if resolved_cls and resolved_cls != EXTERNAL:
                    hits, how = self.repo.lookup_on_type(resolved_cls, mem, len(args), self.ctx.rel)
                    if hits:
                        for h in hits:
                            self._edge(caller, mname_node.start_byte, h, how, None)
                        return
                self._edge(caller, mname_node.start_byte, None, "type-resolved", f"{cls_fqn}.{mem}")
                return
            for wc in self.ctx.static_wildcards:
                if wc in self.repo.types:
                    hits, how = self.repo.lookup_on_type(wc, mname, len(args), self.ctx.rel)
                    if hits:
                        for h in hits:
                            self._edge(caller, mname_node.start_byte, h, how, None)
                        return
            self._edge(caller, mname_node.start_byte, None, "unresolved", None)
            return

        if rtype == EXTERNAL:
            self._edge(caller, mname_node.start_byte, None, "type-resolved", None)
            return
        if rtype is not None:
            hits, how = self.repo.lookup_on_type(rtype, mname, len(args), self.ctx.rel)
            if hits:
                for h in hits:
                    self._edge(caller, mname_node.start_byte, h, how, None)
                return
            self._edge(caller, mname_node.start_byte, None, "unresolved", None)
            return
        hits, how = self.repo.lookup_by_name(mname, len(args), self.ctx.rel)
        if hits:
            for h in hits:
                self._edge(caller, mname_node.start_byte, h, how, None)
        else:
            self._edge(caller, mname_node.start_byte, None, "unresolved", None)

    def _emit_java_new(
        self, node, caller: str, owner: _TypeInfo | None, env: dict[str, str | None], depth: int
    ) -> None:
        tnode = node.child_by_field_name("type")
        if tnode is None:
            return
        raw = _java_type_text(tnode)
        args = _named(node.child_by_field_name("arguments"))
        line, col = self.ctx.offsets.line_col(tnode.start_byte)
        self.table["calls"].append(
            [
                node.start_byte,
                node.end_byte,
                line,
                col,
                "<init>",
                raw,
                [[a.start_byte, a.end_byte] for a in args],
                False,
            ]
        )
        fqn = self.repo.resolve_type_name(raw, self.ctx, owner)
        if fqn is None or fqn == EXTERNAL:
            return
        info = self.repo.get_type(fqn, self.ctx.rel)
        if info is None:
            return
        hits = [m for m in info.methods.get("<init>", ()) if m.matches_arity(len(args))]
        for h in hits:
            self._edge(caller, tnode.start_byte, h, "type-resolved", None)

    def _emit_java_mref(
        self, node, caller: str, owner: _TypeInfo | None, env: dict[str, str | None], depth: int
    ) -> None:
        children = [c for c in node.children if c.is_named or _text(c) in ("this", "super", "new")]
        if len(children) < 2:
            return
        recv_node, name_node = children[0], children[-1]
        mname = "<init>" if _text(name_node) == "new" else _text(name_node)
        rtype = self._java_expr_type(recv_node, owner, env, depth + 1)
        if not rtype or rtype == EXTERNAL:
            return
        info = self.repo.get_type(rtype, self.ctx.rel)
        if info is None:
            return
        hits = info.methods.get(mname, ())
        for h in hits:
            how = "type-resolved" if not info.is_abstract else "override"
            self._edge(caller, name_node.start_byte, h, how, None)

    # ------------------------------------------------------------------
    # Kotlin emission
    # ------------------------------------------------------------------

    def _emit_kt_type(self, node, outer: str | None) -> None:
        name_node = node.child_by_field_name("name") or next(
            (c for c in _named(node) if c.type == "identifier"), None
        )
        if name_node is None:
            return
        simple = _clean_ident(_text(name_node))
        fqn = (
            f"{outer}.{simple}"
            if outer
            else (f"{self.ctx.pkg}.{simple}" if self.ctx.pkg else simple)
        )
        info = self.repo.get_type(fqn, self.ctx.rel)
        body = next((c for c in _named(node) if c.type == "class_body"), None)
        if info is None or body is None:
            return
        for member in _named(body):
            if member.type == "function_declaration":
                line = member.start_point[0] + 1
                mn = member.child_by_field_name("name") or next(
                    (c for c in _named(member) if c.type == "identifier"), None
                )
                if mn is None:
                    continue
                mname = _clean_ident(_text(mn))
                m = next((x for x in info.methods.get(mname, ()) if x.line == line), None)
                if m is not None:
                    self._emit_kt_func(member, m, owner=info)
            elif member.type == "secondary_constructor":
                line = member.start_point[0] + 1
                m = next((x for x in info.methods.get("<init>", ()) if x.line == line), None)
                if m is not None:
                    self._emit_kt_func(member, m, owner=info)
            elif member.type == "companion_object":
                cname_node = next((c for c in _named(member) if c.type == "identifier"), None)
                csimple = _clean_ident(_text(cname_node)) if cname_node is not None else "Companion"
                cinfo = self.repo.get_type(f"{fqn}.{csimple}", self.ctx.rel)
                cbody = next((c for c in _named(member) if c.type == "class_body"), None)
                if cinfo is not None and cbody is not None:
                    for cm in _named(cbody):
                        if cm.type == "function_declaration":
                            line = cm.start_point[0] + 1
                            mn = cm.child_by_field_name("name") or next(
                                (c for c in _named(cm) if c.type == "identifier"), None
                            )
                            if mn is None:
                                continue
                            m = next(
                                (
                                    x
                                    for x in cinfo.methods.get(_clean_ident(_text(mn)), ())
                                    if x.line == line
                                ),
                                None,
                            )
                            if m is not None:
                                self._emit_kt_func(cm, m, owner=cinfo)
            elif member.type in ("class_declaration", "object_declaration"):
                self._emit_kt_type(member, outer=fqn)

    def _emit_kt_func(self, node, m: _Method, owner: _TypeInfo | None) -> None:
        fbody = next((c for c in _named(node) if c.type in ("function_body", "block")), None)
        if fbody is None:
            return
        pcontainer = next((c for c in _named(node) if c.type == "function_value_parameters"), None)
        pnodes = [c for c in _named(pcontainer) if c.type == "parameter"] if pcontainer else []
        self._add_func(m, fbody, pnodes, owner.fqn if owner else None)
        # Expression-body functions (`fun f(x: String) = expr`) return the body directly
        expr_kids = [c for c in _named(fbody) if c.type != "block"]
        if fbody.type == "function_body" and expr_kids:
            self.table["returns"].append(
                [expr_kids[0].start_byte, expr_kids[0].end_byte, m.qualname]
            )
        env: dict[str, str | None] = {}
        for pn, pt in zip(m.params, m.param_types, strict=True):
            if pn:
                env[pn] = self.repo.resolve_type_name(pt, self.ctx, owner)
        self._walk_kt(fbody, m.qualname, owner, env, depth=0)

    def _kt_expr_type(
        self, node, owner: _TypeInfo | None, env: dict[str, str | None], depth: int
    ) -> str | None:
        if node is None or depth > MAX_DEPTH:
            return None
        kind = node.type
        if kind == "parenthesized_expression":
            inner = _named(node)
            return self._kt_expr_type(inner[0], owner, env, depth + 1) if inner else None
        if kind == "this_expression":
            return env.get("this") or (owner.fqn if owner else None)
        if kind == "identifier":
            name = _clean_ident(_text(node))
            if name in env:
                return env[name]
            if owner is not None and name in owner.field_resolved:
                return owner.field_resolved[name]
            return self.repo.resolve_type_name(name, self.ctx, owner)
        if kind == "call_expression":
            kids = _named(node)
            if not kids:
                return None
            callee = kids[0]
            if callee.type == "identifier":
                cname = _clean_ident(_text(callee))
                t = self.repo.resolve_type_name(cname, self.ctx, owner)
                if t and t != EXTERNAL:
                    return t
                if owner is not None:
                    hits, _ = self.repo.lookup_on_type(owner.fqn, cname, 0, self.ctx.rel)
                    if hits and hits[0].return_type:
                        return self.repo.resolve_type_name(
                            hits[0].return_type,
                            self.repo.ctxs[hits[0].file],
                            self.repo.get_type(hits[0].owner, hits[0].file),
                        )
            elif callee.type == "navigation_expression":
                nkids = _named(callee)
                if len(nkids) >= 2:
                    rtype = self._kt_expr_type(nkids[0], owner, env, depth + 1)
                    if rtype == EXTERNAL:
                        return EXTERNAL
                    mname = _clean_ident(_text(nkids[-1]))
                    if rtype and rtype != EXTERNAL:
                        hits, _ = self.repo.lookup_on_type(rtype, mname, 0, self.ctx.rel)
                        if hits and hits[0].return_type:
                            return self.repo.resolve_type_name(
                                hits[0].return_type,
                                self.repo.ctxs[hits[0].file],
                                self.repo.get_type(hits[0].owner, hits[0].file),
                            )
        return None

    def _walk_kt(
        self, node, caller: str, owner: _TypeInfo | None, env: dict[str, str | None], depth: int
    ) -> None:
        if depth > MAX_DEPTH:
            return
        kind = node.type
        if kind == "property_declaration":
            vd = next((c for c in _named(node) if c.type == "variable_declaration"), None)
            eq_seen = False
            rhs = None
            for c in node.children:
                if not c.is_named and _text(c) == "=":
                    eq_seen = True
                elif eq_seen and c.is_named:
                    rhs = c
                    break
            if rhs is not None:
                self._walk_kt(rhs, caller, owner, env, depth + 1)
            if vd is not None:
                pn_node = next((c for c in _named(vd) if c.type == "identifier"), None)
                if pn_node is not None:
                    pname = _clean_ident(_text(pn_node))
                    ann = _kt_param_type(vd)
                    if ann:
                        env[pname] = self.repo.resolve_type_name(ann, self.ctx, owner)
                    elif rhs is not None:
                        env[pname] = self._kt_expr_type(rhs, owner, env, depth + 1)
            return
        if kind == "return_expression":
            vals = _named(node)
            if vals:
                self.table["returns"].append([vals[0].start_byte, vals[0].end_byte, caller])
        if kind == "call_expression":
            self._emit_kt_call(node, caller, owner, env, depth)
            return
        for c in _named(node):
            self._walk_kt(c, caller, owner, env, depth + 1)

    def _emit_kt_call(
        self, node, caller: str, owner: _TypeInfo | None, env: dict[str, str | None], depth: int
    ) -> None:
        kids = _named(node)
        if not kids:
            return
        callee = kids[0]
        args_node = next((c for c in kids[1:] if c.type == "value_arguments"), None)
        lam_node = next(
            (c for c in kids[1:] if c.type in ("annotated_lambda", "lambda_literal")), None
        )
        pos_args: list = []
        kw_args: list[tuple[str, object]] = []
        if args_node is not None:
            for va in _named(args_node):
                if va.type != "value_argument":
                    continue
                vakids = _named(va)
                if not vakids:
                    continue
                has_eq = any(not c.is_named and _text(c) == "=" for c in va.children)
                if has_eq and len(vakids) >= 2 and vakids[0].type == "identifier":
                    kw_args.append((_clean_ident(_text(vakids[0])), vakids[-1]))
                else:
                    pos_args.append(vakids[-1])
        arity = len(pos_args) + len(kw_args)

        recv_node = None
        tok_node = None
        if callee.type == "identifier":
            tok_node = callee
        elif callee.type == "navigation_expression":
            nkids = _named(callee)
            if len(nkids) >= 2:
                recv_node, tok_node = nkids[0], nkids[-1]

        if tok_node is None:
            for c in kids:
                self._walk_kt(c, caller, owner, env, depth + 1)
            return

        mname = _clean_ident(_text(tok_node))
        line, col = self.ctx.offsets.line_col(tok_node.start_byte)
        self.table["calls"].append(
            [
                node.start_byte,
                node.end_byte,
                line,
                col,
                mname,
                _text(recv_node) if recv_node is not None else None,
                [[a.start_byte, a.end_byte] for a in pos_args],
                False,
            ]
        )
        for kw_name, kw_expr in kw_args:
            self.table["call_keywords"].append(
                [
                    node.start_byte,
                    node.end_byte,
                    kw_name,
                    kw_expr.start_byte,
                    kw_expr.end_byte,
                ]
            )

        # Resolve target
        rtype: str | None = None
        if recv_node is not None:
            rtype = self._kt_expr_type(recv_node, owner, env, depth + 1)
            if rtype == EXTERNAL:
                self._edge(caller, tok_node.start_byte, None, "type-resolved", None)
            elif rtype is not None:
                hits, how = self.repo.lookup_on_type(rtype, mname, arity, self.ctx.rel)
                if hits:
                    for h in hits:
                        self._edge(caller, tok_node.start_byte, h, how, None)
                elif mname not in _KT_SCOPE_IT and mname not in _KT_SCOPE_THIS:
                    self._edge(caller, tok_node.start_byte, None, "unresolved", None)
            else:
                hits, how = self.repo.lookup_by_name(mname, arity, self.ctx.rel)
                if hits:
                    for h in hits:
                        self._edge(caller, tok_node.start_byte, h, how, None)
                else:
                    self._edge(caller, tok_node.start_byte, None, "unresolved", None)
        else:
            # Unqualified call: constructor, enclosing class, imported/same-package top-level fn
            resolved_type = self.repo.resolve_type_name(mname, self.ctx, owner)
            if resolved_type and resolved_type != EXTERNAL:
                tinfo = self.repo.get_type(resolved_type, self.ctx.rel)
                ctors = (
                    [m for m in tinfo.methods.get("<init>", ()) if m.matches_arity(arity)]
                    if tinfo is not None
                    else []
                )
                for h in ctors:
                    self._edge(caller, tok_node.start_byte, h, "type-resolved", None)
            elif (
                owner is not None
                and self.repo.lookup_on_type(owner.fqn, mname, arity, self.ctx.rel)[0]
            ):
                hits, how = self.repo.lookup_on_type(owner.fqn, mname, arity, self.ctx.rel)
                for h in hits:
                    self._edge(caller, tok_node.start_byte, h, how, None)
            elif mname in self.ctx.imports:
                target_fqn = self.ctx.imports[mname]
                pkg, fn = target_fqn.rsplit(".", 1) if "." in target_fqn else ("", target_fqn)
                hits = [
                    m
                    for m in self.repo.pkg_funcs.get(pkg, {}).get(fn, ())
                    if m.matches_arity(arity)
                ]
                if hits:
                    for h in hits:
                        self._edge(caller, tok_node.start_byte, h, "type-resolved", None)
                else:
                    self._edge(caller, tok_node.start_byte, None, "type-resolved", target_fqn)
            else:
                top_hits = [
                    m
                    for m in self.repo.pkg_funcs.get(self.ctx.pkg, {}).get(mname, ())
                    if m.matches_arity(arity)
                ]
                if top_hits:
                    for h in top_hits:
                        self._edge(caller, tok_node.start_byte, h, "type-resolved", None)
                else:
                    self._edge(caller, tok_node.start_byte, None, "unresolved", None)

        # Walk arguments
        for a in pos_args:
            self._walk_kt(a, caller, owner, env, depth + 1)
        for _, kw_expr in kw_args:
            self._walk_kt(kw_expr, caller, owner, env, depth + 1)

        # Walk trailing lambda (binding `it` or `this` for Kotlin scope functions)
        if lam_node is not None:
            lam_env = dict(env)
            lam_owner = owner
            if recv_node is not None and rtype and rtype != EXTERNAL:
                if mname in _KT_SCOPE_IT:
                    lam_env["it"] = rtype
                elif mname in _KT_SCOPE_THIS:
                    lam_env["this"] = rtype
                    lam_owner = self.repo.get_type(rtype, self.ctx.rel) or owner
            self._walk_kt(lam_node, caller, lam_owner, lam_env, depth + 1)


def resolve_calls(root: Path, cache: bool = True) -> tuple[list[CallEdge], dict[str, dict]]:
    """Return (edges, tables) for all Java and Kotlin source files under root."""
    root = Path(root).resolve()
    files = opengrep.sources(root, {"java", "kotlin"})
    if not files:
        return [], {}
    store = _store(root) if cache else None
    env = _env(root, files) if store is not None else None
    if store is not None:
        old = _load(store, env, set(files))
        if old is not None:
            return old
    repo = _Repo(root, files)
    edges: list[CallEdge] = []
    tables: dict[str, dict] = {}
    for rel in files:
        ctx = repo.ctxs.get(rel)
        if ctx is None:
            continue
        table, found = _Emitter(repo, ctx).run()
        tables[rel] = table
        edges.extend(found)
    edges.sort(key=_order)
    if store is not None:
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
    return cache / f"calls-jvm-{hashlib.sha256(str(root).encode()).hexdigest()[:32]}.json"


def _digest(root: Path, rel: str) -> str:
    data = opengrep.read_source(root / rel, root)
    return "-" if data is None else hashlib.sha256(data).hexdigest()


def _env(root: Path, files: list[str]) -> dict:
    try:
        sitter = importlib.metadata.version("tree-sitter")
    except importlib.metadata.PackageNotFoundError:
        sitter = "unknown"
    return {
        "format": CACHE_FORMAT,
        "resolver": RESOLVER,
        "grammar": [sitter, version()],
        "tree": {rel: _digest(root, rel) for rel in files},
    }


def _jvm_rows(table: dict) -> bool:
    kws = table.get("call_keywords")
    if kws is None:
        return True
    return isinstance(kws, list) and all(
        isinstance(r, list)
        and len(r) == 5
        and type(r[0]) is int
        and type(r[1]) is int
        and isinstance(r[2], str)
        and type(r[3]) is int
        and type(r[4]) is int
        for r in kws
    )


def _load(store: Path, env: dict, files: set[str]) -> tuple[list[CallEdge], dict] | None:
    try:
        data = json.loads(store.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("env") != env:
        return None
    rows, tables = data.get("edges"), data.get("tables")
    if not (isinstance(rows, list) and isinstance(tables, dict)):
        return None
    if not _well_formed(tables, files) or not all(_jvm_rows(t) for t in tables.values()):
        return None
    try:
        return _edges(rows, files), tables
    except (KeyError, TypeError, ValueError):
        return None
