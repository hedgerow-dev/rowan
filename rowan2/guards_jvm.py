"""Java and Kotlin guard extraction into rowan2.guards's neutral IR.

Parses .java files with tree-sitter-java and .kt/.kts files with
tree-sitter-kotlin. Returns None when a grammar is unavailable, the file cannot
be read, or the syntax tree has parse errors.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path

from rowan2 import opengrep

JVM_EXTS = (".java", ".kt", ".kts")

_BARE_CR = re.compile(rb"\r(?!\n)")
_KT_INTERP = re.compile(r"(?<!\\)\$[A-Za-z_{]")
_PATH_SIMPLE_TYPES = frozenset({"Path", "java.nio.file.Path"})
_JAVA_COLLAPSERS = frozenset({"normalize", "toRealPath", "getCanonicalPath", "getCanonicalFile"})
_JAVA_PATH_ABS = frozenset({"toRealPath", "toAbsolutePath"})
_JAVA_PATH_CHAIN = frozenset({"resolve", "normalize", "toAbsolutePath", "toRealPath"})
_JAVA_PATH_FACTORIES = frozenset({("Paths", "get"), ("Path", "of")})
_JAVA_COLL_FACTORIES = frozenset(
    {("Set", "of"), ("List", "of"), ("Arrays", "asList"), ("Collections", "singletonList")}
)
_JAVA_COLL_WRAPPERS = frozenset(
    {("Collections", "unmodifiableSet"), ("Collections", "unmodifiableList")}
)
_JAVA_MAP_FACTORIES = frozenset({("Map", "of"), ("Collections", "singletonMap")})
_JAVA_FUNCS = frozenset(
    {
        "method_declaration",
        "constructor_declaration",
        "lambda_expression",
        "compact_constructor_declaration",
    }
)
_JAVA_LOOPS = frozenset(
    {"for_statement", "enhanced_for_statement", "while_statement", "do_statement"}
)
_JAVA_STR_LITS = frozenset({"string_literal", "text_block"})
_JAVA_NUM_LITS = frozenset(
    {"decimal_integer_literal", "hex_integer_literal", "decimal_floating_point_literal"}
)
_JAVA_BOOL_LITS = frozenset({"true", "false"})
_KT_FUNCS = frozenset(
    {"function_declaration", "secondary_constructor", "lambda_literal", "anonymous_function"}
)
_KT_LOOPS = frozenset({"for_statement", "while_statement", "do_while_statement"})
_KT_COLL_FACTORIES = frozenset({"setOf", "listOf", "emptySet", "emptyList"})
_KT_MAP_FACTORIES = frozenset({"mapOf", "emptyMap"})
_KT_NUM_LITS = frozenset({"integer_literal", "long_literal", "real_literal", "hex_literal"})


def jvm_facts(path: Path, root: Path) -> dict | None:
    """Return the neutral guard IR for a Java or Kotlin file, or None."""
    ext = path.suffix.lower()
    if ext == ".java":
        tree, source = _parse_java(path, root)
        if tree is None or source is None:
            return None
        try:
            return _JavaFile(tree, source).facts()
        except RecursionError:
            return None
    if ext in (".kt", ".kts"):
        tree, source = _parse_kt(path, root)
        if tree is None or source is None:
            return None
        try:
            return _KtFile(tree, source).facts()
        except RecursionError:
            return None
    return None


def _parse_java(path: Path, root: Path):
    try:
        import tree_sitter_java
        from tree_sitter import Language, Parser
    except ImportError:
        return None, None
    source = opengrep.read_source(path, root)
    if source is None:
        return None, None
    source = _BARE_CR.sub(b"\n", source)
    tree = Parser(Language(tree_sitter_java.language())).parse(source).root_node
    return (None, None) if tree.has_error else (tree, source)


def _parse_kt(path: Path, root: Path):
    try:
        import tree_sitter_kotlin
        from tree_sitter import Language, Parser
    except ImportError:
        return None, None
    source = opengrep.read_source(path, root)
    if source is None:
        return None, None
    source = _BARE_CR.sub(b"\n", source)
    tree = Parser(Language(tree_sitter_kotlin.language())).parse(source).root_node
    return (None, None) if tree.has_error else (tree, source)


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _named(node) -> list:
    return [c for c in node.named_children if "comment" not in c.type] if node is not None else []


def _line_col(source: bytes, byte_off: int) -> tuple[int, int]:
    """1-based line and 0-based UTF-8 code-point column, matching resolve_jvm._Offsets."""
    line_start = source.rfind(b"\n", 0, byte_off) + 1
    line = source.count(b"\n", 0, line_start) + 1
    col = len(source[line_start:byte_off].decode("utf-8", "replace"))
    return line, col


def _java_unescape(body: str) -> str | None:
    out: list[str] = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\":
            nxt = body[i + 1 : i + 2]
            if nxt in ("\\", '"', "'"):
                out.append(nxt)
                i += 2
                continue
            return None
        out.append(ch)
        i += 1
    return "".join(out)


def _java_str(node) -> str | None:
    if node is None:
        return None
    if node.type == "string_literal":
        text = _text(node)
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            return _java_unescape(text[1:-1])
    return None


def _is_bare_root_lit(value: str | None) -> bool:
    return value is not None and value in ("", "/", "\\", ".")


def _eval_const_path(parts: list[str]) -> str:
    cleaned = [p.replace("\\", "/") for p in parts if p]
    if not cleaned:
        return ""
    return posixpath.normpath("/".join(cleaned))


_JAVA_SAFE_PATTERN_FLAGS = frozenset(
    {
        "0",
        "Pattern.CASE_INSENSITIVE",
        "Pattern.UNICODE_CASE",
        "Pattern.UNICODE_CHARACTER_CLASS",
        "Pattern.LITERAL",
        "Pattern.CANON_EQ",
        "Pattern.COMMENTS",
        "Pattern.DOTALL",
        "Pattern.UNIX_LINES",
        "java.util.regex.Pattern.CASE_INSENSITIVE",
        "java.util.regex.Pattern.UNICODE_CASE",
        "java.util.regex.Pattern.UNICODE_CHARACTER_CLASS",
        "java.util.regex.Pattern.LITERAL",
        "java.util.regex.Pattern.CANON_EQ",
        "java.util.regex.Pattern.COMMENTS",
        "java.util.regex.Pattern.DOTALL",
        "java.util.regex.Pattern.UNIX_LINES",
    }
)
_KT_SAFE_REGEX_OPTIONS = frozenset(
    {
        "RegexOption.IGNORE_CASE",
        "RegexOption.DOT_MATCHES_ALL",
        "RegexOption.LITERAL",
        "RegexOption.COMMENTS",
        "RegexOption.CANON_EQ",
        "RegexOption.UNIX_LINES",
        "kotlin.text.RegexOption.IGNORE_CASE",
        "kotlin.text.RegexOption.DOT_MATCHES_ALL",
        "kotlin.text.RegexOption.LITERAL",
        "kotlin.text.RegexOption.COMMENTS",
        "kotlin.text.RegexOption.CANON_EQ",
        "kotlin.text.RegexOption.UNIX_LINES",
    }
)


def _is_path_type_text(text: str | None) -> bool:
    if not text:
        return False
    clean = text.strip().rstrip("?")
    return clean in _PATH_SIMPLE_TYPES


def _ident_reads(node) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for n in _walk(node):
        if n.type == "identifier":
            parent = n.parent
            if parent is not None and parent.type == "method_invocation":
                if parent.child_by_field_name("name") == n:
                    continue
            if parent is not None and parent.type == "field_access":
                if parent.child_by_field_name("field") == n:
                    continue
            name = _text(n)
            if name not in seen:
                seen.add(name)
                out.append(name)
    return out


def _java_unwrap(node):
    while node is not None and node.type in ("parenthesized_expression", "cast_expression"):
        if node.type == "cast_expression":
            node = node.child_by_field_name("value")
        else:
            kids = _named(node)
            node = kids[0] if kids else None
    return node


def _java_args(call) -> list:
    return _named(call.child_by_field_name("arguments"))


def _java_recv_name(call) -> tuple[str | None, str]:
    obj = call.child_by_field_name("object")
    name = call.child_by_field_name("name")
    mname = _text(name) if name is not None else ""
    if obj is None:
        return None, mname
    obj = _java_unwrap(obj)
    if obj is None:
        return None, mname
    if obj.type in ("identifier", "scoped_identifier", "type_identifier"):
        return _text(obj), mname
    return None, mname


def _java_has_multiline_flag(args: list) -> bool:
    if len(args) < 2:
        return False
    raw = _text(args[1]).strip()
    while raw.startswith("(") and raw.endswith(")"):
        raw = raw[1:-1].strip()
    parts = [p.strip().strip("()") for p in raw.split("|")]
    return not parts or not all(p in _JAVA_SAFE_PATTERN_FLAGS for p in parts)


def _java_has_modifiers(node, required: tuple[str, ...]) -> bool:
    mods = next((c for c in node.children if c.type == "modifiers"), None)
    if mods is None:
        return False
    text = _text(mods)
    return all(re.search(rf"\b{m}\b", text) for m in required)


class _JavaFile:
    """Neutral guard IR extractor for a single Java source file."""

    def __init__(self, root, source: bytes):
        self.root = root
        self.source = source
        self.consts: dict[str, str | None] = {}
        self.colls: set[str] = set()
        self.map_colls: set[str] = set()
        self.regexes: dict[str, tuple[str, str]] = {}
        self.path_fields: set[str] = set()
        self.const_expr_colls: set[str] = set()
        self.imports_java_net_uri = False
        self._scan_imports(root)
        self._scan_fields(root)
        self._drop_escaped()

    def _scan_imports(self, tree) -> None:
        for node in _named(tree):
            if node.type == "import_declaration":
                text = _text(node)
                if "static " in text:
                    continue
                if "java.net.URI;" in text or "java.net.*;" in text:
                    self.imports_java_net_uri = True

    def _scan_fields(self, tree) -> None:
        counts: dict[str, int] = {}
        for node in _walk(tree):
            if node.type != "field_declaration":
                continue
            type_node = node.child_by_field_name("type")
            is_path = type_node is not None and _is_path_type_text(_text(type_node))
            is_final = _java_has_modifiers(node, ("final",))
            is_static_final = _java_has_modifiers(node, ("static", "final"))
            is_private = _java_has_modifiers(node, ("private",))
            for decl in _named(node):
                if decl.type != "variable_declarator":
                    continue
                name_node = decl.child_by_field_name("name")
                if name_node is None:
                    continue
                name = _text(name_node)
                counts[name] = counts.get(name, 0) + 1
                if is_path and is_final:
                    self.path_fields.add(name)
                if not is_static_final:
                    continue
                val = _java_unwrap(decl.child_by_field_name("value"))
                if val is None:
                    continue
                sval = self._const_str(val, set())
                if sval is not None:
                    self.consts[name] = sval
                    continue
                if val.type == "method_invocation":
                    if self._is_const_coll(val, allow_arrays=is_private):
                        self.colls.add(name)
                    elif self._is_const_map(val):
                        self.map_colls.add(name)
                    else:
                        recv, mname = _java_recv_name(val)
                        args = _java_args(val)
                        if recv == "Pattern" and mname == "compile" and args:
                            pat = _java_str(_java_unwrap(args[0]))
                            if pat is not None:
                                flags = "m" if _java_has_multiline_flag(args) else ""
                                self.regexes[name] = (pat, flags)
        for name, count in counts.items():
            if count > 1:
                self.consts.pop(name, None)
                self.colls.discard(name)
                self.map_colls.discard(name)
                self.regexes.pop(name, None)
                self.path_fields.discard(name)

    def _drop_escaped(self) -> None:
        for node in _walk(self.root):
            if node.type != "identifier":
                continue
            name = _text(node)
            if name not in self.colls and name not in self.map_colls and name not in self.regexes:
                continue
            parent = node.parent
            if parent is not None and parent.type == "variable_declarator":
                if parent.child_by_field_name("name") == node:
                    grand = parent.parent
                    if grand is not None and grand.type == "field_declaration":
                        continue
            if name in self.regexes:
                if (
                    parent is not None
                    and parent.type == "method_invocation"
                    and parent.child_by_field_name("object") == node
                    and _text(parent.child_by_field_name("name")) in ("matcher",)
                ):
                    continue
                del self.regexes[name]
                continue
            if name in self.colls:
                if (
                    parent is not None
                    and parent.type == "method_invocation"
                    and parent.child_by_field_name("object") == node
                    and _text(parent.child_by_field_name("name")) in ("contains", "size", "isEmpty")
                ):
                    continue
                self.colls.discard(name)
            if name in self.map_colls:
                if (
                    parent is not None
                    and parent.type == "method_invocation"
                    and parent.child_by_field_name("object") == node
                    and _text(parent.child_by_field_name("name"))
                    in ("containsKey", "size", "isEmpty")
                ):
                    continue
                self.map_colls.discard(name)

    def _is_const_lit(self, node) -> bool:
        node = _java_unwrap(node)
        if node is None:
            return False
        return (
            node.type in _JAVA_STR_LITS
            or node.type in _JAVA_NUM_LITS
            or node.type in _JAVA_BOOL_LITS
        )

    def _is_const_coll(self, node, allow_arrays: bool = False) -> bool:
        node = _java_unwrap(node)
        if node is None or node.type != "method_invocation":
            return False
        recv, mname = _java_recv_name(node)
        args = _java_args(node)
        if (recv, mname) in _JAVA_COLL_WRAPPERS and len(args) == 1:
            return self._is_const_coll(args[0], allow_arrays=True)
        if (recv, mname) in _JAVA_COLL_FACTORIES:
            if (recv, mname) == ("Arrays", "asList") and not allow_arrays:
                return False
            return bool(args) and all(self._is_const_lit(a) for a in args)
        return False

    def _is_const_map(self, node) -> bool:
        node = _java_unwrap(node)
        if node is None or node.type != "method_invocation":
            return False
        recv, mname = _java_recv_name(node)
        args = _java_args(node)
        if (recv, mname) in _JAVA_MAP_FACTORIES and args and len(args) % 2 == 0:
            return all(self._is_const_lit(args[i]) for i in range(0, len(args), 2))
        return False

    def facts(self) -> dict:
        funcs = []
        for node in _walk(self.root):
            if node.type in _JAVA_FUNCS and node.child_by_field_name("body") is not None:
                body = node.child_by_field_name("body")
                if body.type == "block":
                    funcs.append(self._func(node, body))
        return {"lang": "java", "funcs": funcs}

    def _func(self, fn, body) -> dict:
        scope: set[str] = set()
        params: list[str | None] = []
        path_vars: set[str] = set()
        stores: list[list] = []
        loops: list[list[int]] = []
        returns = 0
        has_finally_return = False

        pnode = fn.child_by_field_name("parameters")
        if pnode is not None:
            for p in _named(pnode):
                if p.type in ("formal_parameter", "spread_parameter"):
                    name_n = p.child_by_field_name("name")
                    if name_n is not None:
                        pname = _text(name_n)
                        scope.add(pname)
                        params.append(pname if p.type == "formal_parameter" else None)
                        tnode = p.child_by_field_name("type")
                        if tnode is not None and _is_path_type_text(_text(tnode)):
                            path_vars.add(pname)
                    else:
                        params.append(None)

        # Pre-pass to collect local names and Path-typed vars.
        stack = [(c, False) for c in body.children]
        while stack:
            n, nested = stack.pop()
            line = n.start_point[0] + 1
            kind = n.type
            if kind == "return_statement" and not nested:
                returns += 1
            if kind == "finally_clause" and not nested:
                if any(c.type == "return_statement" for c in _walk(n)):
                    has_finally_return = True
            if kind in ("lambda_expression", "object_creation_expression"):
                if (
                    kind == "object_creation_expression"
                    and n.child_by_field_name("class_body") is None
                ):
                    stack += [(c, nested) for c in n.children]
                    continue
                nested = True
            elif kind == "local_variable_declaration":
                tnode = n.child_by_field_name("type")
                declared_path = tnode is not None and _is_path_type_text(_text(tnode))
                for decl in _named(n):
                    if decl.type == "variable_declarator":
                        nn = decl.child_by_field_name("name")
                        if nn is not None:
                            lname = _text(nn)
                            scope.add(lname)
                            stores.append([lname, line, nested])
                            rhs = decl.child_by_field_name("value")
                            if declared_path or (
                                tnode is not None
                                and _text(tnode) == "var"
                                and self._is_path_expr(rhs, path_vars)
                            ):
                                path_vars.add(lname)
            elif kind == "assignment_expression":
                left = n.child_by_field_name("left")
                root_name = self._assign_root(left)
                if root_name:
                    stores.append([root_name, line, nested])
                    if root_name in path_vars:
                        rhs = n.child_by_field_name("right")
                        if not self._is_path_expr(rhs, path_vars):
                            path_vars.discard(root_name)
            elif kind == "update_expression":
                kids = _named(n)
                if kids:
                    root_name = self._assign_root(kids[0])
                    if root_name:
                        stores.append([root_name, line, nested])
            elif kind in ("enhanced_for_statement", "catch_formal_parameter"):
                nn = n.child_by_field_name("name")
                if nn is not None:
                    lname = _text(nn)
                    scope.add(lname)
                    stores.append([lname, line, nested])
            if kind in _JAVA_LOOPS:
                loops.append([line, n.end_point[0] + 1])
            stack += [(c, nested) for c in n.children]

        # Add only class-level final Path fields that are not shadowed by locals/params.
        path_vars |= self.path_fields - scope
        # Propagate path_vars one more pass for `var b = a.resolve(x)` where a was discovered later.
        self._path_vars = path_vars
        self._scope = scope
        self._propagate_path_vars(body)
        # Any variable assigned a non-Path value in a simple assignment cannot remain in path_vars.
        for n in _walk(body):
            if n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    nm = _text(left)
                    if nm in self._path_vars and not self._is_path_expr(
                        n.child_by_field_name("right"), self._path_vars
                    ):
                        self._path_vars.discard(nm)

        return {
            "start": fn.start_point[0] + 1,
            "end": fn.end_point[0] + 1,
            "locals": sorted(scope),
            "stores": stores,
            "loops": loops,
            "body": self._block(body, scope),
            "params": params,
            "returns": returns,
            "wrapped": has_finally_return,
        }

    def _propagate_path_vars(self, body) -> None:
        changed = True
        while changed:
            changed = False
            for n in _walk(body):
                if n.type == "local_variable_declaration":
                    tnode = n.child_by_field_name("type")
                    if tnode is None or _text(tnode) != "var":
                        continue
                    for decl in _named(n):
                        if decl.type != "variable_declarator":
                            continue
                        nn = decl.child_by_field_name("name")
                        rhs = decl.child_by_field_name("value")
                        if nn is not None and _text(nn) not in self._path_vars:
                            if self._is_path_expr(rhs, self._path_vars):
                                self._path_vars.add(_text(nn))
                                changed = True

    @staticmethod
    def _assign_root(node) -> str | None:
        while node is not None and node.type in (
            "field_access",
            "array_access",
            "parenthesized_expression",
        ):
            if node.type == "field_access":
                node = node.child_by_field_name("object")
            elif node.type == "array_access":
                node = node.child_by_field_name("array")
            else:
                kids = _named(node)
                node = kids[0] if kids else None
        return _text(node) if node is not None and node.type == "identifier" else None

    def _is_path_expr(self, node, path_vars: set[str]) -> bool:
        node = _java_unwrap(node)
        if node is None:
            return False
        if node.type == "identifier":
            return _text(node) in path_vars
        if node.type == "field_access":
            obj = _java_unwrap(node.child_by_field_name("object"))
            f = node.child_by_field_name("field")
            return (
                obj is not None
                and obj.type == "this"
                and f is not None
                and _text(f) in self.path_fields
            )
        if node.type != "method_invocation":
            return False
        recv, mname = _java_recv_name(node)
        if (recv, mname) in _JAVA_PATH_FACTORIES:
            return True
        if mname == "toPath":
            return True
        if mname in _JAVA_PATH_CHAIN:
            obj = node.child_by_field_name("object")
            return obj is not None and self._is_path_expr(obj, path_vars)
        return False

    def _is_bare_root_path(self, node, scope: set[str]) -> bool:
        node = _java_unwrap(node)
        while node is not None and node.type == "method_invocation":
            _, mname = _java_recv_name(node)
            if mname in ("normalize", "toAbsolutePath", "toRealPath", "toPath") and not _java_args(
                node
            ):
                node = _java_unwrap(node.child_by_field_name("object"))
                continue
            break
        if node is None:
            return False
        if node.type in _JAVA_STR_LITS:
            return _is_bare_root_lit(_java_str(node))
        if node.type == "method_invocation":
            recv, mname = _java_recv_name(node)
            args = _java_args(node)
            if (recv, mname) in _JAVA_PATH_FACTORIES and args:
                vals = [self._const_str(a, scope) for a in args]
                if all(v is not None for v in vals):
                    return _is_bare_root_lit(_eval_const_path([v for v in vals if v is not None]))
                return any(v == ".." for v in vals)
        if node.type == "object_creation_expression":
            tn = node.child_by_field_name("type")
            args = _java_args(node)
            if tn is not None and _text(tn) in ("File", "java.io.File") and args:
                vals = [self._const_str(a, scope) for a in args]
                if all(v is not None for v in vals):
                    return _is_bare_root_lit(_eval_const_path([v for v in vals if v is not None]))
                return any(v == ".." for v in vals)
        return False

    def _is_url_ctor(self, node) -> str | None:
        node = _java_unwrap(node)
        if node is None:
            return None
        if node.type == "object_creation_expression":
            tn = node.child_by_field_name("type")
            args = _java_args(node)
            ttext = _text(tn) if tn is not None else ""
            is_uri = ttext == "java.net.URI" or (ttext == "URI" and self.imports_java_net_uri)
            if is_uri and len(args) == 1:
                arg = _java_unwrap(args[0])
                if arg is not None and arg.type == "identifier":
                    return _text(arg)
        if node.type == "method_invocation":
            recv, mname = _java_recv_name(node)
            args = _java_args(node)
            is_uri_create = (recv, mname) == ("java.net.URI", "create") or (
                (recv, mname) == ("URI", "create") and self.imports_java_net_uri
            )
            if is_uri_create and len(args) == 1:
                arg = _java_unwrap(args[0])
                if arg is not None and arg.type == "identifier":
                    return _text(arg)
        return None

    def _block(self, node, scope: set[str]) -> list[dict]:
        return [self._stmt(s, scope) for s in _named(node)]

    def _stmt(self, node, scope: set[str]) -> dict:
        out: dict = {"line": node.start_point[0] + 1, "end": node.end_point[0] + 1}
        kind = node.type
        if kind == "if_statement":
            cons = node.child_by_field_name("consequence")
            then = (
                self._block(cons, scope)
                if cons is not None and cons.type == "block"
                else ([self._stmt(cons, scope)] if cons is not None else [])
            )
            then_nodes = (
                _named(cons)
                if cons is not None and cons.type == "block"
                else ([cons] if cons else [])
            )
            blocks = [then]
            alt = node.child_by_field_name("alternative")
            if alt is not None:
                blocks.append(
                    self._block(alt, scope) if alt.type == "block" else [self._stmt(alt, scope)]
                )
            out.update(
                kind="if",
                test=self._cond(node.child_by_field_name("condition"), scope),
                exits=bool(then_nodes) and self._exits(then_nodes[-1]),
                blocks=blocks,
            )
        elif kind in _JAVA_LOOPS:
            body = node.child_by_field_name("body")
            if body is not None:
                blocks = (
                    [self._block(body, scope)]
                    if body.type == "block"
                    else [[self._stmt(body, scope)]]
                )
                out["blocks"] = blocks
        elif kind == "block":
            out["blocks"] = [self._block(node, scope)]
        elif kind == "try_statement" or kind == "try_with_resources_statement":
            parts = []
            tb = node.child_by_field_name("body")
            if tb is not None:
                parts.append(self._block(tb, scope))
            for ch in _named(node):
                if ch.type in ("catch_clause", "finally_clause"):
                    cb = ch.child_by_field_name("body")
                    if cb is not None:
                        parts.append(self._block(cb, scope))
            out["blocks"] = parts
        elif kind == "switch_expression":
            body = node.child_by_field_name("body")
            if body is not None:
                out["blocks"] = [
                    [self._stmt(s, scope) for s in _named(grp) if s.type != "switch_label"]
                    for grp in _named(body)
                    if grp.type in ("switch_block_statement_group", "switch_rule")
                ]
        elif kind == "local_variable_declaration":
            assigns = []
            line = node.start_point[0] + 1
            for decl in _named(node):
                if decl.type == "variable_declarator":
                    nn = decl.child_by_field_name("name")
                    rhs = decl.child_by_field_name("value")
                    if nn is not None and rhs is not None:
                        assigns.append(
                            {
                                "line": line,
                                "targets": [_text(nn)],
                                "value": self._value(rhs, scope),
                                "reads": _ident_reads(rhs),
                                "decl": True,
                            }
                        )
            out["assigns"] = assigns
        elif kind == "expression_statement":
            kids = _named(node)
            if kids and kids[0].type == "assignment_expression":
                ae = kids[0]
                op_node = ae.child_by_field_name("operator")
                left = ae.child_by_field_name("left")
                rhs = ae.child_by_field_name("right")
                root_name = self._assign_root(left)
                if root_name:
                    plain = (
                        op_node is not None
                        and _text(op_node) == "="
                        and left is not None
                        and left.type == "identifier"
                    )
                    out["assigns"] = [
                        {
                            "line": node.start_point[0] + 1,
                            "targets": [root_name],
                            "value": self._value(rhs, scope) if plain and rhs is not None else None,
                            "reads": _ident_reads(rhs) if rhs is not None else [],
                        }
                    ]
            elif kids and kids[0].type == "method_invocation":
                mi = kids[0]
                nm = mi.child_by_field_name("name")
                args = _java_args(mi)
                sargs = [
                    s["name"]
                    for a in args
                    if (s := self._subject(a)) is not None and not s.get("host")
                ]
                if nm is not None and sargs:
                    out.update(kind="call_stmt", name=_text(nm), args=sargs)
        elif kind == "return_statement":
            kids = _named(node)
            val = _java_unwrap(kids[0]) if kids else None
            ret = "other"
            if val is None or val.type in ("false", "null_literal"):
                ret = "false"
            out.update(
                kind="return", ret=ret, test=self._cond(val, scope) if val is not None else None
            )
        return out

    @staticmethod
    def _exits(node) -> bool:
        if node.type in (
            "return_statement",
            "throw_statement",
            "continue_statement",
            "break_statement",
        ):
            return True
        if node.type == "expression_statement":
            kids = _named(node)
            if kids and kids[0].type == "method_invocation":
                recv, mname = _java_recv_name(kids[0])
                if (recv, mname) in (("System", "exit"), ("java.lang.System", "exit")):
                    return True
        return False

    def _collapse_of(self, node) -> tuple[bool, bool, str | None]:
        """Return (is_collapsed, is_absolute, single_ident_of) for a Java call."""
        node = _java_unwrap(node)
        if node is None or node.type != "method_invocation":
            return False, False, None
        obj = _java_unwrap(node.child_by_field_name("object"))
        _, mname = _java_recv_name(node)
        if mname not in _JAVA_COLLAPSERS or obj is None:
            return False, False, None
        is_abs = mname in ("toRealPath", "getCanonicalPath", "getCanonicalFile")
        # Walk receiver chain to find whether it starts with toAbsolutePath or an ident.
        cur = obj
        while cur is not None and cur.type == "method_invocation":
            c_obj = _java_unwrap(cur.child_by_field_name("object"))
            c_recv, c_mname = _java_recv_name(cur)
            if c_mname in _JAVA_PATH_ABS:
                is_abs = True
            if (c_recv, c_mname) in _JAVA_PATH_FACTORIES:
                is_abs = True
                break
            cur = c_obj
        of = _text(obj) if obj.type == "identifier" else None
        return True, is_abs, of

    def _value(self, node, scope: set[str]) -> dict | None:
        node = _java_unwrap(node)
        if node is None:
            return None
        if self._is_bare_root_path(node, scope):
            return {"bare_root": True}
        if self._is_const_lit(node):
            return {"const": True}
        if node.type == "identifier":
            name = _text(node)
            if name in self.consts and name not in scope:
                if _is_bare_root_lit(self.consts[name]):
                    return {"bare_root": True}
                return {"copy": name, "const": True}
            return {"copy": name}
        url_src = self._is_url_ctor(node)
        if url_src is not None:
            return {"url": url_src}
        bsep = self._base_sep_info(node, scope)
        if bsep is not None:
            return {"base_sep": bsep}
        is_col, is_abs, of = self._collapse_of(node)
        if is_col:
            out: dict = {"collapse": True, "of": of}
            if is_abs:
                out["abs"] = True
                out["reads"] = _ident_reads(node)
            return out
        if node.type == "method_invocation":
            recv, mname = _java_recv_name(node)
            if (recv, mname) in _JAVA_PATH_FACTORIES or mname in ("toPath", "toAbsolutePath"):
                return {"abs": True, "reads": _ident_reads(node)}
        test = self._cond(node, scope)
        if test and "call" in test:
            return {"slot": 0, "call": test["call"]}
        return {"slot": 0, "nil": False, "test": test} if test else None

    def _base_sep_info(self, node, scope: set[str]) -> dict | None:
        node = _java_unwrap(node)
        if node is None or node.type != "binary_expression":
            return None
        op = node.child_by_field_name("operator")
        if op is None or _text(op) != "+":
            return None
        left = _java_unwrap(node.child_by_field_name("left"))
        right = _java_unwrap(node.child_by_field_name("right"))
        if left is None or not self._is_sep(right, scope):
            return None
        if left.type == "identifier":
            return {"base": _text(left), "abs": False, "reads": [_text(left)]}
        if left.type == "method_invocation":
            _, mname = _java_recv_name(left)
            if mname in ("getCanonicalPath", "toAbsolutePath", "toRealPath"):
                return {"base": None, "abs": True, "reads": _ident_reads(left), "expr": _text(left)}
        return None

    def _cond(self, node, scope: set[str]) -> dict | None:
        node = _java_unwrap(node)
        if node is None:
            return None
        kind = node.type
        if kind == "unary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and _text(op) == "!":
                return {"not": self._cond(node.child_by_field_name("operand"), scope)}
            return None
        if kind == "identifier":
            return {"var": _text(node), "nil": False}
        if kind == "binary_expression":
            op_node = node.child_by_field_name("operator")
            if op_node is None:
                return None
            op = _text(op_node)
            left = _java_unwrap(node.child_by_field_name("left"))
            right = _java_unwrap(node.child_by_field_name("right"))
            if op in ("&&", "||"):
                return {
                    "and" if op == "&&" else "or": [
                        self._cond(left, scope),
                        self._cond(right, scope),
                    ]
                }
            if op in ("==", "!=") and left is not None and right is not None:
                return self._eq_cond(left, right, op == "==", scope)
            return None
        if kind != "method_invocation":
            return None
        return self._call_cond(node, scope)

    def _eq_cond(self, left, right, is_eq: bool, scope: set[str]) -> dict | None:
        for a, b in ((left, right), (right, left)):
            if self._is_scheme_expr(a):
                obj = _java_unwrap(a.child_by_field_name("object"))
                if obj is not None and obj.type == "identifier":
                    leaf = {"scheme": {"name": _text(obj), "host": "prop"}}
                    return leaf if is_eq else {"not": leaf}
            lit = self._const_str(b, scope)
            if lit is not None:
                subj = self._subject(a)
                if subj is not None:
                    leaf = {"member": True, "eq": lit, "s": subj}
                    return leaf if is_eq else {"not": leaf}
        if left.type == "identifier" and right.type == "identifier" and is_eq:
            return {"eq_vars": [_text(left), _text(right)]}
        return None

    def _is_scheme_expr(self, node) -> bool:
        if node is None or node.type != "method_invocation":
            return False
        _, mname = _java_recv_name(node)
        return mname in ("getScheme", "getProtocol") and not _java_args(node)

    def _call_cond(self, node, scope: set[str]) -> dict | None:
        recv_name, mname = _java_recv_name(node)
        obj = _java_unwrap(node.child_by_field_name("object"))
        args = _java_args(node)

        # startsWith on Path (component-wise) vs String (requires trailing separator)
        if mname == "startsWith" and len(args) == 1 and obj is not None:
            subj = self._subject(obj)
            if subj is None:
                return self._helper_call(node)
            if self._is_path_expr(obj, self._path_vars):
                return {"prefix": self._path_prefix(args[0], scope), "s": subj}
            return {"prefix": self._str_prefix(args[0], scope), "s": subj}

        # contains for separator guards
        if mname == "contains" and len(args) == 1 and obj is not None:
            if self._is_coll(obj, scope):
                return {"member": True, "s": self._subject(args[0])}
            lit = self._const_str(args[0], scope)
            subj = self._subject(obj)
            if lit is not None and subj is not None:
                return {"contains": {"value": lit, "any": False}, "s": subj}

        # Map.containsKey
        if mname == "containsKey" and len(args) == 1 and obj is not None:
            if self._is_map_coll(obj, scope):
                return {"member": True, "s": self._subject(args[0])}

        # equals / equalsIgnoreCase / Objects.equals
        if mname in ("equals", "equalsIgnoreCase") and len(args) == 1 and obj is not None:
            return self._eq_cond(obj, args[0], True, scope)
        if (recv_name, mname) in (("Objects", "equals"), ("java.util.Objects", "equals")) and len(
            args
        ) == 2:
            return self._eq_cond(args[0], args[1], True, scope)

        # Regex: PAT.matcher(x).matches()/find(), Pattern.matches(p, x), x.matches(p)
        if (
            mname in ("matches", "find")
            and not args
            and obj is not None
            and obj.type == "method_invocation"
        ):
            _, mm = _java_recv_name(obj)
            margs = _java_args(obj)
            if mm == "matcher" and len(margs) == 1:
                pat = self._pattern(obj.child_by_field_name("object"), scope)
                if pat is not None:
                    raw_pat, pflags = pat
                    flags = (
                        pflags
                        if mname == "find"
                        else (pflags + "full" if "m" not in pflags else pflags)
                    )
                    return {"regex": raw_pat, "flags": flags, "s": self._subject(margs[0])}
        if (recv_name, mname) in (
            ("Pattern", "matches"),
            ("java.util.regex.Pattern", "matches"),
        ) and len(args) == 2:
            pat = self._const_str(args[0], scope)
            if pat is not None:
                return {"regex": pat, "flags": "full", "s": self._subject(args[1])}
        if mname == "matches" and len(args) == 1 and obj is not None:
            pat = self._const_str(args[0], scope)
            if pat is not None:
                return {"regex": pat, "flags": "full", "s": self._subject(obj)}

        return self._helper_call(node)

    def _helper_call(self, node) -> dict | None:
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return None
        args = _java_args(node)
        line, col = _line_col(self.source, name_node.start_byte)
        return {
            "call": {
                "line": line,
                "col": col,
                "args": [self._subject(a) for a in args],
                "arg_reads": [_ident_reads(a) for a in args],
                "arg_roots": [self._is_bare_root_path(a, self._scope) for a in args],
            }
        }

    def _path_prefix(self, arg, scope: set[str]) -> dict:
        arg = _java_unwrap(arg)
        if arg is None:
            return {"value": None, "sep": False}
        if self._is_bare_root_path(arg, scope):
            return {"value": "/", "sep": False}
        lit = self._const_str(arg, scope)
        if lit is not None:
            return {"value": lit, "sep": bool(lit.strip("/\\") not in ("", "."))}
        if self._is_path_expr(arg, self._path_vars):
            return {
                "value": None,
                "sep": False,
                "base_ref": {"abs": True, "reads": _ident_reads(arg), "expr": _text(arg)},
            }
        return {"value": None, "sep": False}

    def _str_prefix(self, arg, scope: set[str]) -> dict:
        arg = _java_unwrap(arg)
        if arg is None:
            return {"value": None, "sep": False}
        if arg.type == "identifier":
            name = _text(arg)
            if name in self.consts and name not in scope:
                val = self.consts[name]
                return {"value": val, "sep": (val or "").endswith(("/", "\\"))}
            return {"value": None, "sep": False, "base_ref": {"var": name}}
        bsep = self._base_sep_info(arg, scope)
        if bsep is not None:
            return {"value": None, "sep": False, "base_ref": bsep}
        return {"value": self._const_str(arg, scope), "sep": self._ends_sep(arg, scope)}

    def _pattern(self, node, scope: set[str]) -> tuple[str, str] | None:
        node = _java_unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            name = _text(node)
            return self.regexes.get(name) if name not in scope else None
        if node.type == "method_invocation":
            recv, mname = _java_recv_name(node)
            args = _java_args(node)
            if recv == "Pattern" and mname == "compile" and args:
                pat = _java_str(_java_unwrap(args[0]))
                if pat is not None:
                    return pat, ("m" if _java_has_multiline_flag(args) else "")
        return None

    def _is_coll(self, node, scope: set[str]) -> bool:
        node = _java_unwrap(node)
        if node is None:
            return False
        if node.type == "identifier":
            name = _text(node)
            return name in self.colls and name not in scope
        return self._is_const_coll(node, allow_arrays=True)

    def _is_map_coll(self, node, scope: set[str]) -> bool:
        node = _java_unwrap(node)
        if node is None:
            return False
        if node.type == "identifier":
            name = _text(node)
            return name in self.map_colls and name not in scope
        return self._is_const_map(node)

    def _subject(self, node) -> dict | None:
        node = _java_unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            return {"name": _text(node)}
        if node.type == "field_access":
            obj = _java_unwrap(node.child_by_field_name("object"))
            f = node.child_by_field_name("field")
            if obj is not None and obj.type == "identifier" and f is not None:
                return {"name": f"{_text(obj)}.{_text(f)}"}
            return None
        if node.type != "method_invocation":
            return None
        obj = _java_unwrap(node.child_by_field_name("object"))
        _, mname = _java_recv_name(node)
        args = _java_args(node)
        # u.getHost() or new URI(x).getHost() / URI.create(x).getHost()
        if mname == "getHost" and not args and obj is not None:
            if obj.type == "identifier":
                return {"name": _text(obj), "host": "prop"}
            url_src = self._is_url_ctor(obj)
            if url_src is not None:
                return {"name": url_src, "host": "direct"}
            return None
        if mname in _JAVA_COLLAPSERS and not args and obj is not None:
            cur = obj
            while cur is not None and cur.type == "method_invocation":
                _, cm = _java_recv_name(cur)
                if cm in ("toAbsolutePath", "toRealPath"):
                    cur = _java_unwrap(cur.child_by_field_name("object"))
                    continue
                break
            if cur is not None and cur.type == "identifier":
                return {"name": _text(cur), "collapsed": True}
        if mname in ("toString", "toFile", "toPath") and not args and obj is not None:
            return self._subject(obj)
        return None

    def _const_str(self, node, scope: set[str]) -> str | None:
        node = _java_unwrap(node)
        if node is None:
            return None
        if node.type in _JAVA_STR_LITS:
            return _java_str(node)
        if self._is_sep(node, scope):
            return "/"
        if node.type == "identifier":
            name = _text(node)
            return self.consts.get(name) if name not in scope else None
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and _text(op) == "+":
                left = self._const_str(node.child_by_field_name("left"), scope)
                right = self._const_str(node.child_by_field_name("right"), scope)
                return left + right if left is not None and right is not None else None
        return None

    def _is_const_str_expr(self, node, scope: set[str]) -> bool:
        return self._const_str(node, scope) is not None

    def _ends_sep(self, node, scope: set[str]) -> bool:
        node = _java_unwrap(node)
        if node is None:
            return False
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and _text(op) == "+":
                return self._is_const_str_expr(
                    node.child_by_field_name("left"), scope
                ) and self._ends_sep(node.child_by_field_name("right"), scope)
        if self._is_sep(node, scope):
            return True
        return (self._const_str(node, scope) or "").endswith(("/", "\\"))

    @staticmethod
    def _is_sep(node, scope: set[str]) -> bool:
        node = _java_unwrap(node)
        if node is None:
            return False
        text = _text(node)
        if text in (
            "File.separator",
            "java.io.File.separator",
            "FileSystems.getDefault().getSeparator()",
        ):
            return True
        s = _java_str(node)
        return s is not None and len(s) > 0 and s in ("/", "\\")


# ---------------------------------------------------------------------------
# Kotlin (tree-sitter-kotlin 1.2.0)
# ---------------------------------------------------------------------------


def _kt_unwrap(node):
    while node is not None and node.type == "parenthesized_expression":
        kids = _named(node)
        node = kids[0] if kids else None
    return node


def _kt_str(node) -> str | None:
    """Return literal text for a Kotlin string with no interpolation."""
    node = _kt_unwrap(node)
    if node is None or node.type != "string_literal":
        return None
    parts: list[str] = []
    raw_inner = _text(node)
    if raw_inner.startswith('"""') and raw_inner.endswith('"""'):
        body = raw_inner[3:-3]
        return None if _KT_INTERP.search(body) else body
    for ch in node.children:
        if ch.type in ('"', ""):
            continue
        if ch.type == "string_content":
            parts.append(_text(ch))
        elif ch.type == "escape_sequence":
            esc = _text(ch)
            if esc in ("\\\\", '\\"', "\\$"):
                parts.append(esc[1])
            else:
                return None
        elif ch.is_named:
            # Reject interpolation nodes or unexpected children.
            return None
    joined = "".join(parts)
    if _KT_INTERP.search(joined):
        return None
    return joined


def _kt_args(call) -> list:
    for ch in call.children:
        if ch.type == "value_arguments":
            out = []
            for va in _named(ch):
                if va.type == "value_argument":
                    kids = _named(va)
                    if kids:
                        out.append(kids[-1])
            return out
    return []


def _kt_split_call(node):
    """For a Kotlin call_expression, return (receiver_node_or_None, method_name,
    method_ident_node, args, leading_negated)."""
    if node is None or node.type != "call_expression":
        return None, "", None, [], False
    kids = _named(node)
    if not kids:
        return None, "", None, [], False
    callee = kids[0]
    args = _kt_args(node)
    if callee.type == "identifier":
        return None, _text(callee), callee, args, False
    if callee.type == "navigation_expression":
        nkids = _named(callee)
        if len(nkids) >= 2:
            recv = nkids[0]
            mnode = nkids[-1]
            negated = False
            # Kotlin tree-sitter parses `!out.startsWith(root)` as
            # call_expression(navigation_expression(unary_expression('!', out), 'startsWith'), (root))
            if recv.type == "unary_expression":
                op_tok = next((c for c in recv.children if not c.is_named), None)
                if op_tok is not None and _text(op_tok) == "!":
                    rkids = _named(recv)
                    if rkids:
                        recv = rkids[0]
                        negated = True
            return recv, _text(mnode), mnode, args, negated
    return None, "", None, [], False


def _kt_prop_name(decl) -> str | None:
    vd = next((c for c in _named(decl) if c.type == "variable_declaration"), None)
    if vd is None:
        return None
    ident = next((c for c in _named(vd) if c.type == "identifier"), None)
    return _text(ident) if ident is not None else None


def _kt_prop_type(decl) -> str | None:
    vd = next((c for c in _named(decl) if c.type == "variable_declaration"), None)
    if vd is None:
        return None
    for c in _named(vd):
        if c.type in ("user_type", "nullable_type"):
            return _text(c)
    return None


def _kt_prop_init(decl):
    eq_seen = False
    for c in decl.children:
        if _text(c) == "=":
            eq_seen = True
            continue
        if eq_seen and c.is_named and "comment" not in c.type:
            return c
    return None


def _kt_is_val(decl) -> bool:
    return any(not c.is_named and _text(c) == "val" for c in decl.children)


def _kt_has_multiline_flag(args: list) -> bool:
    if len(args) < 2:
        return False
    opt = _kt_unwrap(args[1])
    if opt is None:
        return True
    if opt.type == "call_expression":
        recv, mname, _, set_args, _ = _kt_split_call(opt)
        if recv is None and mname == "setOf" and set_args:
            return not all(_text(a).strip() in _KT_SAFE_REGEX_OPTIONS for a in set_args)
        return True
    return _text(opt).strip() not in _KT_SAFE_REGEX_OPTIONS


def _kt_binary_parts(node):
    op_node = next(
        (
            c
            for c in node.children
            if not c.is_named and _text(c) in ("&&", "||", "==", "!=", "===", "!==", "+")
        ),
        None,
    )
    if op_node is None:
        return None, None, None
    kids = _named(node)
    if len(kids) != 2:
        return None, None, None
    return _text(op_node), kids[0], kids[1]


class _KtFile:
    """Neutral guard IR extractor for a single Kotlin source file."""

    def __init__(self, root, source: bytes):
        self.root = root
        self.source = source
        self.consts: dict[str, str | None] = {}
        self.colls: set[str] = set()
        self.map_colls: set[str] = set()
        self.regexes: dict[str, tuple[str, str]] = {}
        self.path_fields: set[str] = set()
        self.imports_java_net_uri = False
        self._scan_imports(root)
        self._scan_props(root)
        self._drop_escaped()

    def _scan_imports(self, tree) -> None:
        for node in _named(tree):
            if node.type == "import":
                text = _text(node)
                if ("java.net.URI" in text and " as " not in text) or text.rstrip().endswith(
                    "java.net.*"
                ):
                    self.imports_java_net_uri = True

    def _scan_props(self, tree) -> None:
        counts: dict[str, int] = {}
        for node in _walk(tree):
            if node.type != "property_declaration":
                continue
            # Only top-level, class-body, or companion object properties.
            if node.parent is None or node.parent.type not in ("source_file", "class_body"):
                continue
            name = _kt_prop_name(node)
            if not name:
                continue
            counts[name] = counts.get(name, 0) + 1
            ttext = _kt_prop_type(node)
            if ttext and _is_path_type_text(ttext) and _kt_is_val(node):
                self.path_fields.add(name)
            if not _kt_is_val(node):
                continue
            init = _kt_unwrap(_kt_prop_init(node))
            if init is None:
                continue
            sval = _kt_str(init)
            if sval is not None:
                self.consts[name] = sval
                continue
            if init.type == "call_expression":
                if self._is_const_coll(init):
                    self.colls.add(name)
                elif self._is_const_map(init):
                    self.map_colls.add(name)
                else:
                    recv, mname, _, args, _ = _kt_split_call(init)
                    if args and (
                        (recv is None and mname == "Regex")
                        or (recv is not None and _text(recv) == "Pattern" and mname == "compile")
                    ):
                        pat = _kt_str(args[0])
                        if pat is not None:
                            self.regexes[name] = (pat, "m" if _kt_has_multiline_flag(args) else "")
        for name, count in counts.items():
            if count > 1:
                self.consts.pop(name, None)
                self.colls.discard(name)
                self.map_colls.discard(name)
                self.regexes.pop(name, None)
                self.path_fields.discard(name)

    def _drop_escaped(self) -> None:
        for node in _walk(self.root):
            if node.type != "identifier":
                continue
            name = _text(node)
            if name not in self.colls and name not in self.map_colls and name not in self.regexes:
                continue
            parent = node.parent
            if parent is not None and parent.type == "variable_declaration":
                continue
            if name in self.regexes:
                grand = parent.parent if parent is not None else None
                if (
                    parent is not None
                    and parent.type == "navigation_expression"
                    and grand is not None
                    and grand.type == "call_expression"
                ):
                    continue
                if (
                    parent is not None
                    and parent.type == "unary_expression"
                    and grand is not None
                    and grand.type == "navigation_expression"
                    and grand.parent is not None
                    and grand.parent.type == "call_expression"
                ):
                    op_tok = next((c for c in parent.children if not c.is_named), None)
                    if op_tok is not None and _text(op_tok) == "!":
                        continue
                if (
                    parent is not None
                    and parent.type == "value_argument"
                    and grand is not None
                    and grand.parent is not None
                    and grand.parent.type == "call_expression"
                ):
                    continue
                del self.regexes[name]
                continue
            if name in self.colls:
                if parent is not None and parent.type in ("in_expression", "navigation_expression"):
                    continue
                if (
                    parent is not None
                    and parent.type == "unary_expression"
                    and parent.parent is not None
                    and parent.parent.type == "navigation_expression"
                ):
                    op_tok = next((c for c in parent.children if not c.is_named), None)
                    if op_tok is not None and _text(op_tok) == "!":
                        continue
                self.colls.discard(name)
            if name in self.map_colls:
                if parent is not None and parent.type in ("in_expression", "navigation_expression"):
                    continue
                if (
                    parent is not None
                    and parent.type == "unary_expression"
                    and parent.parent is not None
                    and parent.parent.type == "navigation_expression"
                ):
                    op_tok = next((c for c in parent.children if not c.is_named), None)
                    if op_tok is not None and _text(op_tok) == "!":
                        continue
                self.map_colls.discard(name)

    def _is_const_lit(self, node) -> bool:
        node = _kt_unwrap(node)
        if node is None:
            return False
        return (
            (node.type == "string_literal" and _kt_str(node) is not None)
            or node.type in _KT_NUM_LITS
            or node.type == "boolean_literal"
        )

    def _is_const_coll(self, node) -> bool:
        node = _kt_unwrap(node)
        if node is None or node.type != "call_expression":
            return False
        recv, mname, _, args, _ = _kt_split_call(node)
        if recv is None and mname in _KT_COLL_FACTORIES:
            return all(self._is_const_lit(a) for a in args)
        return False

    def _is_const_map(self, node) -> bool:
        node = _kt_unwrap(node)
        if node is None or node.type != "call_expression":
            return False
        recv, mname, _, args, _ = _kt_split_call(node)
        if recv is None and mname in _KT_MAP_FACTORIES:
            for a in args:
                if a.type == "infix_expression":
                    kids = _named(a)
                    if not kids or not self._is_const_lit(kids[0]):
                        return False
                else:
                    return False
            return True
        return False

    def facts(self) -> dict:
        funcs = []
        for node in _walk(self.root):
            if node.type in _KT_FUNCS:
                fb = next((c for c in _named(node) if c.type == "function_body"), None)
                blk = next((c for c in _named(fb) if c.type == "block"), None) if fb else None
                if blk is not None:
                    funcs.append(self._func(node, blk))
        return {"lang": "kotlin", "funcs": funcs}

    def _func(self, fn, body) -> dict:
        scope: set[str] = set()
        params: list[str | None] = []
        path_vars: set[str] = set()
        stores: list[list] = []
        loops: list[list[int]] = []
        returns = 0
        has_finally_return = False

        pcontainer = next((c for c in _named(fn) if c.type == "function_value_parameters"), None)
        if pcontainer is not None:
            for p in _named(pcontainer):
                if p.type == "parameter":
                    ident = next((c for c in _named(p) if c.type == "identifier"), None)
                    tno = next(
                        (c for c in _named(p) if c.type in ("user_type", "nullable_type")), None
                    )
                    if ident is not None:
                        pname = _text(ident)
                        scope.add(pname)
                        params.append(pname)
                        if tno is not None and _is_path_type_text(_text(tno)):
                            path_vars.add(pname)
                    else:
                        params.append(None)

        stack = [(c, False) for c in body.children]
        while stack:
            n, nested = stack.pop()
            line = n.start_point[0] + 1
            kind = n.type
            if kind == "return_expression" and not nested:
                returns += 1
            if kind == "finally_block" and not nested:
                if any(c.type == "return_expression" for c in _walk(n)):
                    has_finally_return = True
            if kind in ("lambda_literal", "anonymous_function", "object_literal"):
                nested = True
            elif kind == "property_declaration":
                lname = _kt_prop_name(n)
                if lname:
                    scope.add(lname)
                    stores.append([lname, line, nested])
                    ttext = _kt_prop_type(n)
                    init = _kt_prop_init(n)
                    if (ttext and _is_path_type_text(ttext)) or self._is_path_expr(init, path_vars):
                        path_vars.add(lname)
            elif kind == "assignment":
                kids = _named(n)
                if kids:
                    rname = self._assign_root(kids[0])
                    if rname:
                        stores.append([rname, line, nested])
                        if rname in path_vars and len(kids) >= 2:
                            if not self._is_path_expr(kids[1], path_vars):
                                path_vars.discard(rname)
            if kind in _KT_LOOPS:
                loops.append([line, n.end_point[0] + 1])
            stack += [(c, nested) for c in n.children]

        path_vars |= self.path_fields - scope
        self._path_vars = path_vars
        self._scope = scope
        self._propagate_path_vars(body)
        # Discard any variable reassigned to a non-Path expression (fixes LIFO pre-pass).
        for n in _walk(body):
            if n.type == "assignment":
                kids = _named(n)
                if len(kids) >= 2 and kids[0].type == "identifier":
                    nm = _text(kids[0])
                    if nm in self._path_vars and not self._is_path_expr(kids[1], self._path_vars):
                        self._path_vars.discard(nm)
        return {
            "start": fn.start_point[0] + 1,
            "end": fn.end_point[0] + 1,
            "locals": sorted(scope),
            "stores": stores,
            "loops": loops,
            "body": self._block(body, scope),
            "params": params,
            "returns": returns,
            "wrapped": has_finally_return,
        }

    def _propagate_path_vars(self, body) -> None:
        changed = True
        while changed:
            changed = False
            for n in _walk(body):
                if n.type == "property_declaration":
                    lname = _kt_prop_name(n)
                    init = _kt_prop_init(n)
                    if (
                        lname
                        and lname not in self._path_vars
                        and self._is_path_expr(init, self._path_vars)
                    ):
                        self._path_vars.add(lname)
                        changed = True

    @staticmethod
    def _assign_root(node) -> str | None:
        while node is not None and node.type in (
            "navigation_expression",
            "indexing_expression",
            "parenthesized_expression",
        ):
            kids = _named(node)
            node = kids[0] if kids else None
        return _text(node) if node is not None and node.type == "identifier" else None

    def _is_path_expr(self, node, path_vars: set[str]) -> bool:
        node = _kt_unwrap(node)
        if node is None:
            return False
        if node.type == "identifier":
            return _text(node) in path_vars
        if node.type == "navigation_expression":
            kids = _named(node)
            return (
                len(kids) == 2
                and kids[0].type == "this_expression"
                and _text(kids[1]) in self.path_fields
            )
        if node.type != "call_expression":
            return False
        recv, mname, _, _, _ = _kt_split_call(node)
        if recv is None and mname == "Path":
            return True
        if recv is not None and (_text(recv), mname) in _JAVA_PATH_FACTORIES:
            return True
        if mname == "toPath":
            return True
        if mname in _JAVA_PATH_CHAIN and recv is not None:
            return self._is_path_expr(recv, path_vars)
        return False

    def _is_bare_root_path(self, node, scope: set[str]) -> bool:
        node = _kt_unwrap(node)
        while node is not None and node.type == "call_expression":
            recv, mname, _, args, _ = _kt_split_call(node)
            if (
                recv is not None
                and mname in ("normalize", "toAbsolutePath", "toRealPath", "toPath")
                and not args
            ):
                node = _kt_unwrap(recv)
                continue
            break
        if node is None:
            return False
        if node.type == "string_literal":
            return _is_bare_root_lit(_kt_str(node))
        if node.type == "call_expression":
            recv, mname, _, args, _ = _kt_split_call(node)
            if args and (
                (recv is None and mname in ("Path", "File"))
                or (recv is not None and (_text(recv), mname) in _JAVA_PATH_FACTORIES)
            ):
                vals = [self._const_str(a, scope) for a in args]
                if all(v is not None for v in vals):
                    return _is_bare_root_lit(_eval_const_path([v for v in vals if v is not None]))
                return any(v == ".." for v in vals)
        return False

    def _is_url_ctor(self, node) -> str | None:
        node = _kt_unwrap(node)
        if node is None or node.type != "call_expression":
            return None
        recv, mname, _, args, _ = _kt_split_call(node)
        if len(args) != 1:
            return None
        rtext = _text(recv) if recv is not None else None
        is_uri = (
            (rtext == "java.net" and mname == "URI")
            or (rtext == "java.net.URI" and mname == "create")
            or (rtext is None and mname == "URI" and self.imports_java_net_uri)
            or (rtext == "URI" and mname == "create" and self.imports_java_net_uri)
        )
        if is_uri:
            arg = _kt_unwrap(args[0])
            if arg is not None and arg.type == "identifier":
                return _text(arg)
        return None

    def _block(self, node, scope: set[str]) -> list[dict]:
        return [self._stmt(s, scope) for s in _named(node)]

    def _if_parts(self, node):
        """Return (cond, then_node, else_node_or_None) for Kotlin if_expression."""
        cond = None
        then_node = None
        else_node = None
        seen_else = False
        seen_rparen = False
        for c in node.children:
            t = _text(c)
            if not c.is_named:
                if t == ")":
                    seen_rparen = True
                elif t == "else":
                    seen_else = True
                continue
            if "comment" in c.type:
                continue
            if not seen_rparen:
                cond = c
            elif not seen_else:
                then_node = c
            else:
                else_node = c
        return cond, then_node, else_node

    def _stmt(self, node, scope: set[str]) -> dict:
        out: dict = {"line": node.start_point[0] + 1, "end": node.end_point[0] + 1}
        kind = node.type
        if kind == "if_expression":
            cond, then_node, else_node = self._if_parts(node)
            then = (
                self._block(then_node, scope)
                if then_node is not None and then_node.type == "block"
                else ([self._stmt(then_node, scope)] if then_node is not None else [])
            )
            then_nodes = (
                _named(then_node)
                if then_node is not None and then_node.type == "block"
                else ([then_node] if then_node is not None else [])
            )
            blocks = [then]
            if else_node is not None:
                blocks.append(
                    self._block(else_node, scope)
                    if else_node.type == "block"
                    else [self._stmt(else_node, scope)]
                )
            out.update(
                kind="if",
                test=self._cond(cond, scope),
                exits=bool(then_nodes) and self._exits(then_nodes[-1]),
                blocks=blocks,
            )
        elif kind in _KT_LOOPS:
            blk = next((c for c in _named(node) if c.type == "block"), None)
            if blk is not None:
                out["blocks"] = [self._block(blk, scope)]
        elif kind == "block":
            out["blocks"] = [self._block(node, scope)]
        elif kind == "try_expression":
            parts = []
            for ch in _named(node):
                if ch.type == "block":
                    parts.append(self._block(ch, scope))
                elif ch.type in ("catch_block", "finally_block"):
                    cb = next((c for c in _named(ch) if c.type == "block"), None)
                    if cb is not None:
                        parts.append(self._block(cb, scope))
            out["blocks"] = parts
        elif kind == "property_declaration":
            lname = _kt_prop_name(node)
            init = _kt_prop_init(node)
            if lname and init is not None:
                out["assigns"] = [
                    {
                        "line": node.start_point[0] + 1,
                        "targets": [lname],
                        "value": self._value(init, scope),
                        "reads": _ident_reads(init),
                        "decl": True,
                    }
                ]
        elif kind == "assignment":
            kids = _named(node)
            eq_tok = next(
                (
                    c
                    for c in node.children
                    if not c.is_named and _text(c) in ("=", "+=", "-=", "*=", "/=")
                ),
                None,
            )
            if len(kids) == 2:
                rname = self._assign_root(kids[0])
                if rname:
                    plain = (
                        eq_tok is not None and _text(eq_tok) == "=" and kids[0].type == "identifier"
                    )
                    out["assigns"] = [
                        {
                            "line": node.start_point[0] + 1,
                            "targets": [rname],
                            "value": self._value(kids[1], scope) if plain else None,
                            "reads": _ident_reads(kids[1]),
                        }
                    ]
        elif kind == "call_expression":
            _, mname, _, args, _ = _kt_split_call(node)
            sargs = [
                s["name"] for a in args if (s := self._subject(a)) is not None and not s.get("host")
            ]
            if mname and sargs:
                out.update(kind="call_stmt", name=mname, args=sargs)
        elif kind == "return_expression":
            kids = _named(node)
            val = _kt_unwrap(kids[0]) if kids else None
            ret = "other"
            if val is None or _text(val) in ("false", "null"):
                ret = "false"
            out.update(
                kind="return", ret=ret, test=self._cond(val, scope) if val is not None else None
            )
        return out

    @staticmethod
    def _exits(node) -> bool:
        if node.type in ("return_expression", "throw_expression", "continue", "break"):
            return True
        if node.type == "call_expression":
            recv, mname, _, _, _ = _kt_split_call(node)
            if (recv is None and mname == "exitProcess") or (
                recv is not None
                and _text(recv) in ("System", "java.lang.System")
                and mname == "exit"
            ):
                return True
        return False

    def _collapse_of(self, node) -> tuple[bool, bool, str | None]:
        node = _kt_unwrap(node)
        if node is None:
            return False, False, None
        if node.type == "navigation_expression":
            kids = _named(node)
            if len(kids) == 2 and _text(kids[-1]) in ("canonicalPath", "canonicalFile"):
                obj = _kt_unwrap(kids[0])
                return (
                    True,
                    True,
                    (_text(obj) if obj is not None and obj.type == "identifier" else None),
                )
            return False, False, None
        if node.type != "call_expression":
            return False, False, None
        recv, mname, _, _, _ = _kt_split_call(node)
        if mname not in _JAVA_COLLAPSERS or recv is None:
            return False, False, None
        is_abs = mname in ("toRealPath", "getCanonicalPath", "getCanonicalFile")
        cur = _kt_unwrap(recv)
        while cur is not None and cur.type == "call_expression":
            cr, cm, _, _, _ = _kt_split_call(cur)
            if cm in _JAVA_PATH_ABS:
                is_abs = True
            if (cr is None and cm == "Path") or (
                cr is not None and (_text(cr), cm) in _JAVA_PATH_FACTORIES
            ):
                is_abs = True
                break
            cur = _kt_unwrap(cr)
        of = _text(recv) if recv.type == "identifier" else None
        return True, is_abs, of

    def _value(self, node, scope: set[str]) -> dict | None:
        node = _kt_unwrap(node)
        if node is None:
            return None
        if self._is_bare_root_path(node, scope):
            return {"bare_root": True}
        if self._is_const_lit(node):
            return {"const": True}
        if node.type == "identifier":
            name = _text(node)
            if name in self.consts and name not in scope:
                if _is_bare_root_lit(self.consts[name]):
                    return {"bare_root": True}
                return {"copy": name, "const": True}
            return {"copy": name}
        url_src = self._is_url_ctor(node)
        if url_src is not None:
            return {"url": url_src}
        bsep = self._base_sep_info(node, scope)
        if bsep is not None:
            return {"base_sep": bsep}
        is_col, is_abs, of = self._collapse_of(node)
        if is_col:
            out: dict = {"collapse": True, "of": of}
            if is_abs:
                out["abs"] = True
                out["reads"] = _ident_reads(node)
            return out
        if node.type == "call_expression":
            recv, mname, _, _, _ = _kt_split_call(node)
            if (
                (recv is None and mname == "Path")
                or (recv is not None and (_text(recv), mname) in _JAVA_PATH_FACTORIES)
                or mname in ("toPath", "toAbsolutePath")
            ):
                return {"abs": True, "reads": _ident_reads(node)}
        test = self._cond(node, scope)
        if test and "call" in test:
            return {"slot": 0, "call": test["call"]}
        return {"slot": 0, "nil": False, "test": test} if test else None

    def _base_sep_info(self, node, scope: set[str]) -> dict | None:
        node = _kt_unwrap(node)
        if node is None or node.type != "binary_expression":
            return None
        op, left, right = _kt_binary_parts(node)
        if op != "+" or left is None or not self._is_sep(right, scope):
            return None
        left = _kt_unwrap(left)
        if left.type == "identifier":
            return {"base": _text(left), "abs": False, "reads": [_text(left)]}
        if left.type == "navigation_expression":
            kids = _named(left)
            if len(kids) == 2 and _text(kids[-1]) == "canonicalPath":
                return {"base": None, "abs": True, "reads": _ident_reads(left), "expr": _text(left)}
        return None

    def _cond(self, node, scope: set[str]) -> dict | None:
        node = _kt_unwrap(node)
        if node is None:
            return None
        kind = node.type
        if kind == "unary_expression":
            op_tok = next((c for c in node.children if not c.is_named), None)
            if op_tok is not None and _text(op_tok) == "!":
                kids = _named(node)
                return {"not": self._cond(kids[0], scope)} if kids else None
            return None
        if kind == "identifier":
            return {"var": _text(node), "nil": False}
        if kind == "in_expression":
            kids = _named(node)
            op_tok = next(
                (c for c in node.children if not c.is_named and _text(c) in ("in", "!in")), None
            )
            if len(kids) == 2 and op_tok is not None and self._is_coll_or_map(kids[1], scope):
                leaf = {"member": True, "s": self._subject(kids[0])}
                return leaf if _text(op_tok) == "in" else {"not": leaf}
            return None
        if kind == "binary_expression":
            op, left, right = _kt_binary_parts(node)
            if op in ("&&", "||"):
                return {
                    "and" if op == "&&" else "or": [
                        self._cond(left, scope),
                        self._cond(right, scope),
                    ]
                }
            if op in ("==", "!=", "===", "!==") and left is not None and right is not None:
                return self._eq_cond(left, right, op in ("==", "==="), scope)
            return None
        if kind != "call_expression":
            return None
        inner = self._call_cond(node, scope)
        _, _, _, _, negated = _kt_split_call(node)
        return {"not": inner} if negated and inner is not None else inner

    def _eq_cond(self, left, right, is_eq: bool, scope: set[str]) -> dict | None:
        for a, b in ((left, right), (right, left)):
            if self._is_scheme_expr(a):
                kids = _named(a)
                if kids and kids[0].type == "identifier":
                    leaf = {"scheme": {"name": _text(kids[0]), "host": "prop"}}
                    return leaf if is_eq else {"not": leaf}
            lit = self._const_str(b, scope)
            if lit is not None:
                subj = self._subject(a)
                if subj is not None:
                    leaf = {"member": True, "eq": lit, "s": subj}
                    return leaf if is_eq else {"not": leaf}
        if left.type == "identifier" and right.type == "identifier" and is_eq:
            return {"eq_vars": [_text(left), _text(right)]}
        return None

    def _is_scheme_expr(self, node) -> bool:
        node = _kt_unwrap(node)
        if node is None:
            return False
        if node.type == "navigation_expression":
            kids = _named(node)
            return len(kids) == 2 and _text(kids[-1]) in ("scheme", "protocol")
        if node.type == "call_expression":
            _, mname, _, args, _ = _kt_split_call(node)
            return mname in ("getScheme", "getProtocol") and not args
        return False

    def _call_cond(self, node, scope: set[str]) -> dict | None:
        recv, mname, _, args, _ = _kt_split_call(node)
        if mname == "startsWith" and len(args) == 1 and recv is not None:
            subj = self._subject(recv)
            if subj is None:
                return self._helper_call(node)
            if self._is_path_expr(recv, self._path_vars):
                return {"prefix": self._path_prefix(args[0], scope), "s": subj}
            return {"prefix": self._str_prefix(args[0], scope), "s": subj}

        if mname == "contains" and len(args) == 1 and recv is not None:
            if self._is_coll(recv, scope):
                return {"member": True, "s": self._subject(args[0])}
            lit = self._const_str(args[0], scope)
            subj = self._subject(recv)
            if lit is not None and subj is not None:
                return {"contains": {"value": lit, "any": False}, "s": subj}

        if mname == "containsKey" and len(args) == 1 and recv is not None:
            if self._is_map_coll(recv, scope):
                return {"member": True, "s": self._subject(args[0])}

        if mname in ("equals", "equalsIgnoreCase") and len(args) == 1 and recv is not None:
            return self._eq_cond(recv, args[0], True, scope)

        # Regex: PAT.matches(x), Regex("...").matches(x), x.matches(Regex("...")), PAT.containsMatchIn(x)
        if mname in ("matches", "containsMatchIn") and len(args) == 1 and recv is not None:
            pat = self._pattern(recv, scope)
            if pat is not None:
                raw_pat, pflags = pat
                flags = (
                    pflags
                    if mname == "containsMatchIn"
                    else (pflags + "full" if "m" not in pflags else pflags)
                )
                return {"regex": raw_pat, "flags": flags, "s": self._subject(args[0])}
            if mname == "matches":
                pat2 = self._pattern(args[0], scope)
                if pat2 is not None:
                    raw_pat, pflags = pat2
                    flags = pflags + "full" if "m" not in pflags else pflags
                    return {"regex": raw_pat, "flags": flags, "s": self._subject(recv)}

        return self._helper_call(node)

    def _helper_call(self, node) -> dict | None:
        _, _, mnode, args, _ = _kt_split_call(node)
        if mnode is None:
            return None
        line, col = _line_col(self.source, mnode.start_byte)
        return {
            "call": {
                "line": line,
                "col": col,
                "args": [self._subject(a) for a in args],
                "arg_reads": [_ident_reads(a) for a in args],
                "arg_roots": [self._is_bare_root_path(a, self._scope) for a in args],
            }
        }

    def _path_prefix(self, arg, scope: set[str]) -> dict:
        arg = _kt_unwrap(arg)
        if arg is None:
            return {"value": None, "sep": False}
        if self._is_bare_root_path(arg, scope):
            return {"value": "/", "sep": False}
        lit = self._const_str(arg, scope)
        if lit is not None:
            return {"value": lit, "sep": bool(lit.strip("/\\") not in ("", "."))}
        if self._is_path_expr(arg, self._path_vars):
            return {
                "value": None,
                "sep": False,
                "base_ref": {"abs": True, "reads": _ident_reads(arg), "expr": _text(arg)},
            }
        return {"value": None, "sep": False}

    def _str_prefix(self, arg, scope: set[str]) -> dict:
        arg = _kt_unwrap(arg)
        if arg is None:
            return {"value": None, "sep": False}
        if arg.type == "identifier":
            name = _text(arg)
            if name in self.consts and name not in scope:
                val = self.consts[name]
                return {"value": val, "sep": (val or "").endswith(("/", "\\"))}
            return {"value": None, "sep": False, "base_ref": {"var": name}}
        bsep = self._base_sep_info(arg, scope)
        if bsep is not None:
            return {"value": None, "sep": False, "base_ref": bsep}
        return {"value": self._const_str(arg, scope), "sep": self._ends_sep(arg, scope)}

    def _pattern(self, node, scope: set[str]) -> tuple[str, str] | None:
        node = _kt_unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            name = _text(node)
            return self.regexes.get(name) if name not in scope else None
        if node.type == "call_expression":
            recv, mname, _, args, _ = _kt_split_call(node)
            if recv is None and mname == "Regex" and args:
                pat = _kt_str(args[0])
                if pat is not None:
                    return pat, ("m" if _kt_has_multiline_flag(args) else "")
            if recv is not None and _text(recv) == "Pattern" and mname == "compile" and args:
                pat = _kt_str(args[0])
                if pat is not None:
                    return pat, ("m" if _kt_has_multiline_flag(args) else "")
        return None

    def _is_coll(self, node, scope: set[str]) -> bool:
        node = _kt_unwrap(node)
        if node is None:
            return False
        if node.type == "identifier":
            name = _text(node)
            return name in self.colls and name not in scope
        return self._is_const_coll(node)

    def _is_map_coll(self, node, scope: set[str]) -> bool:
        node = _kt_unwrap(node)
        if node is None:
            return False
        if node.type == "identifier":
            name = _text(node)
            return name in self.map_colls and name not in scope
        return self._is_const_map(node)

    def _is_coll_or_map(self, node, scope: set[str]) -> bool:
        return self._is_coll(node, scope) or self._is_map_coll(node, scope)

    def _subject(self, node) -> dict | None:
        node = _kt_unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            return {"name": _text(node)}
        if node.type == "navigation_expression":
            kids = _named(node)
            if len(kids) == 2:
                obj = _kt_unwrap(kids[0])
                prop = _text(kids[1])
                if prop == "host":
                    if obj is not None and obj.type == "identifier":
                        return {"name": _text(obj), "host": "prop"}
                    url_src = self._is_url_ctor(obj)
                    if url_src is not None:
                        return {"name": url_src, "host": "direct"}
                    return None
                if prop in ("canonicalPath", "canonicalFile"):
                    if obj is not None and obj.type == "identifier":
                        return {"name": _text(obj), "collapsed": True}
                    return None
                if obj is not None and obj.type == "identifier":
                    return {"name": f"{_text(obj)}.{prop}"}
            return None
        if node.type != "call_expression":
            return None
        recv, mname, _, args, _ = _kt_split_call(node)
        if mname == "getHost" and not args and recv is not None:
            if recv.type == "identifier":
                return {"name": _text(recv), "host": "prop"}
            url_src = self._is_url_ctor(recv)
            if url_src is not None:
                return {"name": url_src, "host": "direct"}
            return None
        if mname in _JAVA_COLLAPSERS and not args and recv is not None:
            cur = _kt_unwrap(recv)
            while cur is not None and cur.type == "call_expression":
                cr, cm, _, _, _ = _kt_split_call(cur)
                if cm in ("toAbsolutePath", "toRealPath"):
                    cur = _kt_unwrap(cr)
                    continue
                break
            if cur is not None and cur.type == "identifier":
                return {"name": _text(cur), "collapsed": True}
        if mname in ("toString", "toFile", "toPath") and not args and recv is not None:
            return self._subject(recv)
        return None

    def _const_str(self, node, scope: set[str]) -> str | None:
        node = _kt_unwrap(node)
        if node is None:
            return None
        if node.type == "string_literal":
            return _kt_str(node)
        if self._is_sep(node, scope):
            return "/"
        if node.type == "identifier":
            name = _text(node)
            return self.consts.get(name) if name not in scope else None
        if node.type == "binary_expression":
            op, left, right = _kt_binary_parts(node)
            if op == "+":
                ls = self._const_str(left, scope)
                rs = self._const_str(right, scope)
                return ls + rs if ls is not None and rs is not None else None
        return None

    def _ends_sep(self, node, scope: set[str]) -> bool:
        node = _kt_unwrap(node)
        if node is None:
            return False
        if node.type == "binary_expression":
            op, left, right = _kt_binary_parts(node)
            if op == "+":
                return (self._const_str(left, scope) is not None) and self._ends_sep(right, scope)
        if self._is_sep(node, scope):
            return True
        return (self._const_str(node, scope) or "").endswith(("/", "\\"))

    @staticmethod
    def _is_sep(node, scope: set[str]) -> bool:
        node = _kt_unwrap(node)
        if node is None:
            return False
        if _text(node) in ("File.separator", "java.io.File.separator"):
            return True
        s = _kt_str(node)
        return s is not None and len(s) > 0 and s in ("/", "\\")
