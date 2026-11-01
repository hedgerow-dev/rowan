"""Go call resolution from the syntax tree (tree-sitter-go): no type checker and no Go
toolchain, and nothing in the scanned repo is run.

resolve_calls() reads every .go file the in-file scan analyzes (rowan2.opengrep.sources,
so vendor/ beside a go.mod and generated files are left out) and returns one CallEdge
per call inside a function, plus the per-file offset tables rowan2.crossfile stitches
flows with, in the shape rowan2.resolve_ts hands over.

How each call is resolved, and how sure that is:

* `pkg.F(...)`, pkg an import: the import path maps to a repo directory through the
  module paths of the repo's go.mod files (nested ones too) and the local replace
  directives of the go.mod governing the importing file (Go honours a replace only in
  the module being built). Go binds package-level names statically and has no
  overloading, so this is the answer a type checker gives: how="type-resolved".
  `F(...)` is looked up the same way in its own package (every file of the directory),
  then in dot imports.
* `x.M(...)`: x's type where the function shows it (a parameter or receiver, `var x T`,
  `x := T{}` or `&T{}`, `new(T)`, a call whose declared result is T, a field of a known
  struct, a type assertion), then T's method or one promoted from an embedded field.
  A Go variable's type never changes, so this is type-resolved too, provided the
  declarations of the name in scope at the call agree (those of the innermost block
  that declares it): a name declared there with two types, or once with a type this
  cannot see, counts as unknown.
* x of a repo interface type: the method on every repo type that has all of the
  interface's methods, how="name-match" (an assumption: matched by method names).
* x of unknown type: the method of the one repo type that has a method of that name
  and arity, how="name-match". With several such types the call is unresolved. With
  none, no repo method can be the target, so it is a call out of the repo (callee
  None); a func-valued field called the same way is the exception.
* Calls into the standard library or other modules keep their qualified name
  ("os/exec.Command", "net/http.Client.Do") with callee_file None, as with Python.
  Builtins and conversions to builtin types are calls into "builtin".

Build constraints are not evaluated: a function defined once per platform (run_unix.go
and run_windows.go) gets an edge to each definition. Calls through func values, values
returned by a bare `return` into named results, and explicit instantiations `F[T](x)`
are not followed.

Results are cached outside the repo, keyed on every .go file, go.mod and go.sum and the
directories the replace directives resolve to, so a rescan of an unchanged repo parses
nothing.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import re
import sys
from dataclasses import astuple, dataclass, field
from pathlib import Path, PurePosixPath

from rowan2 import opengrep
from rowan2.resolve_py import CallEdge, _cache_dir, _order, _save
from rowan2.resolve_ts import _edges, _well_formed

CACHE_FORMAT = 1
MAX_EMBED = 3  # levels of embedded fields searched for a promoted method or field
# Nested type questions (a call chain, a name declared from another name) asked at once;
# past it a type is unknown, so a hostile file's deep nesting cannot overflow the stack.
MAX_DEPTH = 64
# Replace directives read from one go.mod. Real ones have tens; a hostile one with tens of
# thousands would cost a filesystem lookup each. Past it the rest are left out and the
# go.mod is noted in coverage (skipped_modules).
MAX_REPLACES = 1000
BUILTIN_FUNCS = frozenset(
    [
        "append",
        "cap",
        "clear",
        "close",
        "complex",
        "copy",
        "delete",
        "imag",
        "len",
        "make",
        "max",
        "min",
        "new",
        "panic",
        "print",
        "println",
        "real",
        "recover",
    ]
)
BUILTIN_TYPES = frozenset(
    [
        "any",
        "bool",
        "byte",
        "comparable",
        "complex64",
        "complex128",
        "error",
        "float32",
        "float64",
        "int",
        "int8",
        "int16",
        "int32",
        "int64",
        "rune",
        "string",
        "uint",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "uintptr",
    ]
)
EXTERNAL = ("", "")  # the type of a library value whose type is not known
_MAJOR = re.compile(r"v[0-9]+")  # a major version path element, as in example.com/x/v2
_FUNCS = ("function_declaration", "method_declaration", "func_literal")
# The nodes whose end ends the scope of a name declared in them: Go's blocks, explicit
# and implicit.
_BLOCKS = (
    *_FUNCS,
    "block",
    "if_statement",
    "for_statement",
    "expression_switch_statement",
    "type_switch_statement",
    "select_statement",
    "expression_case",
    "type_case",
    "communication_case",
    "default_case",
)

TypeRef = tuple[str, str]  # (package path, type name); "builtin" for builtin types


def version() -> str:
    try:
        return importlib.metadata.version("tree-sitter-go")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def _parser():
    import tree_sitter_go
    from tree_sitter import Language, Parser

    return Parser(Language(tree_sitter_go.language()))


def _text(node) -> str:
    return node.text.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Modules: import paths to repo directories
# ---------------------------------------------------------------------------


def _gomod(text: str) -> tuple[str | None, list[tuple[str, str]]]:
    """A go.mod's module path and its replace directives as (old path, new target)."""
    module, replaces, block = None, [], None
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block:
            if line == ")":
                block = None
                continue
            verb, rest = block, line
        else:
            verb, _, rest = line.partition(" ")
            verb, rest = verb.strip(), rest.strip()
            if rest == "(":
                block = verb
                continue
        if verb == "module" and rest:
            module = rest.split()[0].strip('"')
        elif verb == "replace" and "=>" in rest:
            old, new = (side.split() for side in rest.split("=>", 1))
            if old and new:
                replaces.append((old[0].strip('"'), new[0].strip('"')))
    return module, replaces


@dataclass
class _Modules:
    roots: dict[str, str] = field(default_factory=dict)  # rel dir of a go.mod -> module path
    prefixes: dict[str, str] = field(default_factory=dict)  # module path -> rel dir
    # rel dir of each go.mod read -> its local replaces (replaced path -> rel dir)
    replaces: dict[str, dict[str, str]] = field(default_factory=dict)
    files: list[str] = field(default_factory=list)  # go.mod and go.sum, for the cache key
    skipped: list[str] = field(default_factory=list)  # go.mod files with a replace left out

    def import_path(self, rel_dir: str) -> str | None:
        """The import path of a directory, from its nearest go.mod; None without one."""
        here = PurePosixPath(rel_dir)
        for d in [here, *here.parents]:
            module = self.roots.get(d.as_posix())
            if module is not None:
                rest = here.relative_to(d).as_posix()
                return module if rest == "." else f"{module}/{rest}"
        return None

    def directory(self, path: str, from_dir: str) -> str | None:
        """The repo directory an import path names in a file of from_dir, by its longest
        known prefix: a replace of from_dir's nearest go.mod, else a module path."""
        replaces: dict[str, str] = {}
        here = PurePosixPath(from_dir)
        for d in [here, *here.parents]:
            if d.as_posix() in self.replaces:
                replaces = self.replaces[d.as_posix()]
                break
        parts = path.split("/")
        for n in range(len(parts), 0, -1):
            prefix = "/".join(parts[:n])
            d = replaces.get(prefix, self.prefixes.get(prefix))
            if d is not None:
                return PurePosixPath(d, *parts[n:]).as_posix()
        return None


def _modules(root: Path, dirs: set[str]) -> _Modules:
    """The go.mod files that govern the source directories (each directory's nearest)."""
    out = _Modules()
    seen: set[str] = set()
    for d in sorted(dirs):
        for parent in [PurePosixPath(d), *PurePosixPath(d).parents]:
            rel = parent.as_posix()
            if rel in seen:
                continue
            seen.add(rel)
            data = opengrep.read_source(root / rel / "go.mod", root)
            if data is None:
                continue
            for name in ("go.mod", "go.sum"):
                if opengrep.regular_file(root / rel / name, root):
                    out.files.append((PurePosixPath(rel) / name).as_posix())
            module, replaces = _gomod(data.decode("utf-8", errors="replace"))
            if module:
                out.roots[rel] = module
                out.prefixes.setdefault(module, rel)
            gomod = (PurePosixPath(rel) / "go.mod").as_posix()
            mine = out.replaces[rel] = {}
            for i, (old, new) in enumerate(replaces):
                if i == MAX_REPLACES:
                    out.skipped.append(gomod)
                    break
                if not new.startswith(("./", "../")):
                    continue  # a module version, not a directory
                try:
                    target = (root / rel / new).resolve()
                    found = target.is_relative_to(root) and target.is_dir()
                except RuntimeError:  # a symlink loop before Python 3.13: no directory
                    found = False
                except (OSError, ValueError):  # a NUL byte, a name too long for the OS
                    if gomod not in out.skipped:
                        out.skipped.append(gomod)
                    continue
                if found:
                    mine[old] = target.relative_to(root).as_posix()
    out.files.sort()
    out.skipped.sort()
    return out


# ---------------------------------------------------------------------------
# The repo index: packages, their functions, types and package-level variables
# ---------------------------------------------------------------------------


@dataclass
class _Def:
    file: str
    qualname: str
    line: int
    nparams: int
    variadic: bool
    results: list[TypeRef | None]


@dataclass
class _Type:
    kind: str  # "struct", "interface", "alias" (of its one embedded type) or "other"
    fields: dict[str, TypeRef | None] = field(default_factory=dict)
    embedded: list[TypeRef] = field(default_factory=list)
    methods: set[str] = field(default_factory=set)  # an interface's own methods


@dataclass
class _Pkg:
    funcs: dict[str, list[_Def]] = field(default_factory=dict)
    types: dict[str, _Type] = field(default_factory=dict)
    methods: dict[tuple[str, str], list[_Def]] = field(default_factory=dict)  # (type, name)
    # package-level variable or constant -> how each declaration gives its type: a TypeRef, or a call
    # ("call", file, alias or None, function name, result index); None when unknown
    vars: dict[str, list] = field(default_factory=dict)


@dataclass
class _Ctx:
    """One file: its package path and imports."""

    rel: str
    pkg: str
    imports: dict[str, str]  # alias -> import path
    dots: list[str]
    # import path -> the repo package it names, whose path differs under a replace
    targets: dict[str, str] = field(default_factory=dict)


def _typeref(node, ctx: _Ctx) -> TypeRef | None:
    """The named type a type expression comes down to: pointers, parentheses and type
    arguments dropped. Slices, maps, channels and func types are None."""
    while node is not None and node.type in ("pointer_type", "parenthesized_type", "generic_type"):
        if node.type == "generic_type":
            node = node.child_by_field_name("type")
        else:
            node = node.named_children[0] if node.named_children else None
    if node is None:
        return None
    if node.type == "type_identifier":
        name = _text(node)
        return ("builtin", name) if name in BUILTIN_TYPES else (ctx.pkg, name)
    if node.type == "qualified_type":
        alias = node.child_by_field_name("package")
        name = node.child_by_field_name("name")
        if alias is None or name is None:
            return None
        # A qualifier that is no import this can name is still an import: a library.
        path = ctx.imports.get(_text(alias))
        return EXTERNAL if path is None else (ctx.targets.get(path, path), _text(name))
    return None


def _params(plist) -> list[tuple[list[str], object, bool]]:
    """(names, type node, variadic) per declaration in a parameter list; an unnamed
    parameter has the name "_"."""
    out = []
    for decl in plist.named_children if plist is not None else []:
        if decl.type not in ("parameter_declaration", "variadic_parameter_declaration"):
            continue
        names = [_text(n) for n in decl.children_by_field_name("name")] or ["_"]
        out.append((names, decl.child_by_field_name("type"), decl.type.startswith("variadic")))
    return out


def _results(node, ctx: _Ctx) -> list[TypeRef | None]:
    """The type of each result position of a function."""
    if node is None:
        return []
    if node.type != "parameter_list":
        return [_typeref(node, ctx)]
    return [_typeref(t, ctx) for names, t, _ in _params(node) for _ in names]


def _value_type(value, ctx: _Ctx, index: int):
    """How a package-level variable's initializer gives its type, without a scope."""
    while value is not None and value.type == "unary_expression":
        value = value.child_by_field_name("operand")
    t = value.type if value is not None else None
    if t in ("composite_literal", "type_assertion_expression"):
        return _typeref(value.child_by_field_name("type"), ctx)
    if t == "call_expression":
        f = value.child_by_field_name("function")
        if f is not None and f.type == "identifier":
            return ("call", ctx.rel, None, _text(f), index)
        if f is not None and f.type == "selector_expression":
            operand, name = f.child_by_field_name("operand"), f.child_by_field_name("field")
            if operand is not None and operand.type == "identifier" and name is not None:
                return ("call", ctx.rel, _text(operand), _text(name), index)
    return None


def _default_names(path: str) -> list[str]:
    """The names an import without an alias is likely bound to: its package's name,
    which is by convention the last path element, less a major version (/v2, .v3) and
    a go- prefix or -go suffix (gopkg.in/yaml.v3 is yaml, go-openai is openai)."""
    parts = path.split("/")
    last = parts[-2] if len(parts) > 1 and _MAJOR.fullmatch(parts[-1]) else parts[-1]
    base = re.sub(r"\.v[0-9]+$", "", last).removeprefix("go-").removesuffix("-go")
    return [last, base, re.sub(r"[-.]", "", base)]


def _imports(root_node) -> tuple[dict[str, str], list[str]]:
    imports, defaults, dots = {}, {}, []
    for decl in root_node.named_children:
        if decl.type != "import_declaration":
            continue
        specs = [n for n in decl.named_children if n.type == "import_spec"]
        for group in (n for n in decl.named_children if n.type == "import_spec_list"):
            specs += [n for n in group.named_children if n.type == "import_spec"]
        for spec in specs:
            path_node = spec.child_by_field_name("path")
            if path_node is None:
                continue
            path = _text(path_node).strip('"`')
            alias = spec.child_by_field_name("name")
            if alias is None:
                for name in _default_names(path):
                    defaults.setdefault(name, path)
            elif alias.type == "dot":
                dots.append(path)
            elif alias.type == "package_identifier":
                imports[_text(alias)] = path
    return {**defaults, **imports}, dots


class _Repo:
    def __init__(self, root: Path, files: list[str]):
        self.root = root
        self.parser = _parser()
        self.modules = _modules(root, {str(PurePosixPath(f).parent) for f in files})
        self.pkgs: dict[str, _Pkg] = {}
        self.ctx: dict[str, _Ctx] = {}
        self.dir_pkg: dict[str, str] = {}  # rel dir -> its (non-test) package path
        self.tops: dict[tuple[str, int], str] = {}  # (file, start byte) -> qualname
        self.method_names: dict[TypeRef, set[str]] = {}
        self.by_method: dict[str, list[tuple[TypeRef, _Def]]] = {}
        # Every file's package path first: a type named through an import is recorded
        # under the path of the package the import resolves to.
        for rel in files:
            self.context(rel)
        for ctx in self.ctx.values():
            paths = {*ctx.imports.values(), *ctx.dots}
            ctx.targets = {p: t for p in paths if (t := self.pkg_of_import(p, ctx)) is not None}
        for rel in files:
            self.index(rel)
        for name in self.by_method:
            self.by_method[name].sort(key=lambda p: (p[0], p[1].file, p[1].line))

    def parse(self, rel: str):
        data = opengrep.read_source(self.root / rel, self.root)
        return None if data is None else self.parser.parse(data).root_node

    def context(self, rel: str) -> None:
        tree = self.parse(rel)
        if tree is None:
            return
        clause = next((n for n in tree.named_children if n.type == "package_clause"), None)
        name_node = clause.named_children[0] if clause and clause.named_children else None
        pkg_name = _text(name_node) if name_node is not None else ""
        d = str(PurePosixPath(rel).parent)
        path = self.modules.import_path(d) or (d if d != "." else pkg_name)
        if pkg_name.endswith("_test") and rel.endswith("_test.go"):
            path += "_test"  # an external test package
        else:
            self.dir_pkg.setdefault(d, path)
        imports, dots = _imports(tree)
        self.ctx[rel] = _Ctx(rel, path, imports, dots)
        self.pkgs.setdefault(path, _Pkg())

    def index(self, rel: str) -> None:
        tree = self.parse(rel)
        if tree is None or rel not in self.ctx:
            return
        ctx = self.ctx[rel]
        pkg = self.pkgs[ctx.pkg]
        used: set[str] = set()
        for node in tree.named_children:
            if node.type in ("function_declaration", "method_declaration"):
                self.index_func(node, ctx, pkg, used)
            elif node.type == "type_declaration":
                for spec in node.named_children:
                    if spec.type in ("type_spec", "type_alias"):
                        self.index_type(spec, ctx, pkg)
            elif node.type in ("var_declaration", "const_declaration"):
                for spec in _var_specs(node):
                    type_node = spec.child_by_field_name("type")
                    values = spec.child_by_field_name("value")
                    names = [_text(n) for n in spec.children_by_field_name("name")]
                    vals = values.named_children if values is not None else []
                    for i, n in enumerate(names):
                        if type_node is not None:
                            how = _typeref(type_node, ctx)
                        elif len(vals) == len(names):
                            how = _value_type(vals[i], ctx, 0)
                        elif len(vals) == 1:
                            how = _value_type(vals[0], ctx, i)
                        else:
                            how = None
                        pkg.vars.setdefault(n, []).append(how)

    def index_func(self, node, ctx: _Ctx, pkg: _Pkg, used: set[str]) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is None or node.child_by_field_name("body") is None:
            return
        name = _text(name_node)
        owner = None
        if node.type == "method_declaration":
            recv = _params(node.child_by_field_name("receiver"))
            ref = _typeref(recv[0][1], ctx) if recv else None
            if ref is None or ref[0] != ctx.pkg:
                return
            owner = ref[1]
        qualname = _qualify(used, ctx.pkg, *([owner] if owner else []), name)
        self.tops[(ctx.rel, node.start_byte)] = qualname
        params = _params(node.child_by_field_name("parameters"))
        d = _Def(
            ctx.rel,
            qualname,
            node.start_point[0] + 1,
            sum(len(names) for names, _, _ in params),
            any(v for _, _, v in params),
            _results(node.child_by_field_name("result"), ctx),
        )
        if owner is None:
            pkg.funcs.setdefault(name, []).append(d)
        else:
            pkg.methods.setdefault((owner, name), []).append(d)
            self.method_names.setdefault((ctx.pkg, owner), set()).add(name)
            self.by_method.setdefault(name, []).append(((ctx.pkg, owner), d))

    def index_type(self, spec, ctx: _Ctx, pkg: _Pkg) -> None:
        name_node, type_node = spec.child_by_field_name("name"), spec.child_by_field_name("type")
        if name_node is None or type_node is None:
            return
        if type_node.type == "struct_type":
            typ = _Type("struct")
            for group in (
                n for n in type_node.named_children if n.type == "field_declaration_list"
            ):
                for fd in (n for n in group.named_children if n.type == "field_declaration"):
                    ref = _typeref(fd.child_by_field_name("type"), ctx)
                    names = fd.children_by_field_name("name")
                    for n in names:
                        typ.fields[_text(n)] = ref
                    if not names and ref is not None:
                        typ.embedded.append(ref)
                        typ.fields[ref[1]] = ref  # an embedded field is named by its type
        elif type_node.type == "interface_type":
            typ = _Type("interface")
            for elem in type_node.named_children:
                if elem.type in ("method_elem", "method_spec"):
                    method = elem.child_by_field_name("name")
                    if method is not None:
                        typ.methods.add(_text(method))
                elif elem.type in ("type_elem", "interface_type_name", "constraint_elem"):
                    ref = _typeref(elem.named_children[0], ctx) if elem.named_children else None
                    if ref is not None:
                        typ.embedded.append(ref)
        elif spec.type == "type_alias":
            ref = _typeref(type_node, ctx)
            typ = _Type("alias", embedded=[ref] if ref is not None else [])
        else:
            typ = _Type("other")
        pkg.types.setdefault(_text(name_node), typ)

    # -- lookups --------------------------------------------------------------

    def pkg_of_import(self, path: str, ctx: _Ctx) -> str | None:
        d = self.modules.directory(path, str(PurePosixPath(ctx.rel).parent))
        return None if d is None else self.dir_pkg.get(d)

    def canon(self, ref: TypeRef | None) -> TypeRef | None:
        """The type an alias stands for."""
        for _ in range(MAX_EMBED):
            typ = self.type(ref)
            if typ is None or typ.kind != "alias":
                break
            ref = typ.embedded[0] if typ.embedded else None
        return ref

    def type(self, ref: TypeRef | None) -> _Type | None:
        if ref is None or ref[0] not in self.pkgs:
            return None
        return self.pkgs[ref[0]].types.get(ref[1])

    def field_type(self, ref: TypeRef, name: str, depth: int = 0):
        ref = self.canon(ref)
        typ = self.type(ref)
        if typ is None:
            return EXTERNAL if ref is not None and ref[0] not in self.pkgs else None
        if name in typ.fields:
            return typ.fields[name]
        if depth < MAX_EMBED:
            for e in typ.embedded:
                got = self.field_type(e, name, depth + 1)
                if got is not None:
                    return got
        return None

    def iface_methods(self, ref: TypeRef, depth: int = 0) -> set[str]:
        typ = self.type(self.canon(ref))
        if typ is None or typ.kind != "interface":
            return set()
        out = set(typ.methods)
        if depth < MAX_EMBED:
            for e in typ.embedded:
                out |= self.iface_methods(e, depth + 1)
        return out

    def var_type(self, pkg_path: str, name: str):
        """A package-level variable's type, when every declaration agrees."""
        hows = self.pkgs.get(pkg_path, _Pkg()).vars.get(name)
        if not hows:
            return None
        found = set()
        for how in hows:
            if how is not None and len(how) == 5:  # a call; a TypeRef has two parts
                _, rel, alias, fname, index = how
                how = self.call_result(self.ctx[rel], alias, fname, index)
            found.add(how)
        return found.pop() if len(found) == 1 else None

    def call_result(self, ctx: _Ctx, alias: str | None, fname: str, index: int):
        """The type a package-level call `F()` or `alias.F()` returns at a position."""
        if alias is None:
            defs = self.pkgs[ctx.pkg].funcs.get(fname, [])
        elif alias in ctx.imports:
            target = self.pkg_of_import(ctx.imports[alias], ctx)
            if target is None:
                return EXTERNAL
            defs = self.pkgs[target].funcs.get(fname, [])
        else:
            return None
        results = {tuple(d.results) for d in defs}
        if len(results) != 1:
            return None
        res = results.pop()
        return res[index] if index < len(res) else None


def _var_specs(node) -> list:
    """The specs of a var or const declaration, grouped or not."""
    kinds = ("var_spec", "const_spec")
    specs = [n for n in node.named_children if n.type in kinds]
    for group in (n for n in node.named_children if n.type == "var_spec_list"):
        specs += [n for n in group.named_children if n.type in kinds]
    return specs


def _qualify(used: set[str], *parts: str) -> str:
    base = ".".join(p for p in parts if p)
    q, n = base, 1
    while q in used:
        n += 1
        q = f"{base}#{n}"
    used.add(q)
    return q


# ---------------------------------------------------------------------------
# Inside one function: what a name's type is
# ---------------------------------------------------------------------------


class _Scope:
    """The names declared in one top-level function, closures included, and how each
    declaration gives its type. Closures share it: they see the outer names."""

    def __init__(self, repo: _Repo, ctx: _Ctx, node):
        self.repo, self.ctx = repo, ctx
        self.binders: dict[str, list] = {}  # name -> [("type", node) | ("value", node, i) | None]
        self.scopes: dict[str, list[tuple[int, int]]] = {}  # name -> where each declaration is
        self.memo: dict[tuple, TypeRef | None] = {}  # by (name, declarations in scope)
        self.busy: set[tuple] = set()
        self.calls: dict[tuple[int, int], tuple[list, str]] = {}  # resolved call memo
        self.depth = 0  # type_of calls under way (MAX_DEPTH)
        stack = [node]
        while stack:
            n = stack.pop()
            self.declare(n)
            stack.extend(n.named_children)

    def add(self, name: str, how, decl, start: int) -> None:
        """A declaration of `name` by node `decl`, in scope from byte `start` to the end
        of the block around it."""
        if name != "_":
            self.binders.setdefault(name, []).append(how)
            block = decl if decl.type in _FUNCS else decl.parent
            while block is not None and block.type not in _BLOCKS:
                block = block.parent
            end = block.end_byte if block is not None else decl.end_byte
            self.scopes.setdefault(name, []).append((start, end))

    def declare(self, n) -> None:
        t = n.type
        if t in ("function_declaration", "method_declaration", "func_literal"):
            for key in ("receiver", "parameters", "result"):
                plist = n.child_by_field_name(key)
                if plist is None or plist.type != "parameter_list":
                    continue
                for names, type_node, variadic in _params(plist):
                    for name in names:
                        self.add(name, None if variadic else ("type", type_node), n, n.start_byte)
        elif t == "var_spec":
            type_node = n.child_by_field_name("type")
            values = n.child_by_field_name("value")
            vals = values.named_children if values is not None else []
            names = [_text(x) for x in n.children_by_field_name("name")]
            for i, name in enumerate(names):
                self.add(name, _binder(type_node, vals, len(names), i), n, n.end_byte)
        elif t == "short_var_declaration":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            vals = right.named_children if right is not None else []
            names = left.named_children if left is not None else []
            for i, x in enumerate(names):
                if x.type == "identifier":
                    self.add(_text(x), _binder(None, vals, len(names), i), n, n.end_byte)
        elif t in ("range_clause", "receive_statement", "type_switch_statement"):
            left = n.child_by_field_name("left") or n.child_by_field_name("alias")
            decl, start = n, n.end_byte
            if t == "type_switch_statement" and left is not None:
                decl, start = left, left.end_byte  # the alias is in scope in the clauses
            for x in left.named_children if left is not None else []:
                if x.type == "identifier":
                    self.add(_text(x), None, decl, start)
            if left is not None and left.type == "identifier":
                self.add(_text(left), None, decl, start)
        elif t == "const_spec":
            for x in n.children_by_field_name("name"):
                self.add(_text(x), None, n, n.end_byte)

    def live(self, name: str, at: int) -> tuple[int, ...]:
        """The declarations of `name` in scope at byte `at`, as indexes into its
        binders: those of the innermost block that has one, since an inner `s, ok :=`
        hides the receiver s only until its block ends."""
        spans = [(e, i) for i, (s, e) in enumerate(self.scopes.get(name, ())) if s <= at < e]
        inner = min((e for e, _ in spans), default=None)
        return tuple(i for e, i in spans if e == inner)

    def local(self, name: str, live: tuple[int, ...]) -> TypeRef | None:
        key = (name, live)
        if key in self.memo:
            return self.memo[key]
        if key in self.busy:
            return None
        self.busy.add(key)
        found = set()
        for how in [self.binders[name][i] for i in live]:
            if how is None:
                found.add(None)
            elif how[0] == "type":
                found.add(_typeref(how[1], self.ctx))
            else:
                found.add(self.type_of(how[1], how[2]))
        self.busy.discard(key)
        self.memo[key] = out = found.pop() if len(found) == 1 else None
        return out

    def type_of(self, node, index: int = 0) -> TypeRef | None:
        """An expression's named type, EXTERNAL for a library value, None if unknown."""
        if self.depth >= MAX_DEPTH:
            return None
        self.depth += 1
        try:
            return self._type_of(node, index)
        finally:
            self.depth -= 1

    def _type_of(self, node, index: int) -> TypeRef | None:
        t = node.type
        if t == "identifier":
            name = _text(node)
            live = self.live(name, node.start_byte)
            if live:
                return self.local(name, live)
            return self.repo.var_type(self.ctx.pkg, name)
        if t == "parenthesized_expression":
            return self.type_of(node.named_children[0]) if node.named_children else None
        if t == "unary_expression":
            operand = node.child_by_field_name("operand")
            return None if operand is None else self.type_of(operand)
        if t in ("composite_literal", "type_assertion_expression"):
            return _typeref(node.child_by_field_name("type"), self.ctx)
        if t == "call_expression":
            f = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            new = f is not None and f.type == "identifier" and _text(f) == "new"
            if new and "new" not in self.binders and args:
                return _typeref(args.named_children[0], self.ctx) if args.named_children else None
            targets, how = self.resolve(node)
            if how == "unresolved" or not targets:
                return None
            if targets[0][1] is None:  # out of the repo
                callee = targets[0][0] or ""
                if callee.startswith("builtin.") and callee[8:] in BUILTIN_TYPES:
                    return ("builtin", callee[8:])
                return EXTERNAL
            if how != "type-resolved":
                return None
            results = {tuple(t[3].results) for t in targets}
            if len(results) != 1:
                return None
            res = results.pop()
            return res[index] if index < len(res) else None
        if t == "selector_expression":
            operand, name = node.child_by_field_name("operand"), node.child_by_field_name("field")
            if operand is None or name is None:
                return None
            alias = _text(operand) if operand.type == "identifier" else None
            if alias is not None and self.imported(alias, operand.start_byte):
                target = self.repo.pkg_of_import(self.ctx.imports.get(alias, alias), self.ctx)
                return EXTERNAL if target is None else self.repo.var_type(target, _text(name))
            base = self.type_of(operand)
            if base is None:
                return None
            if base == EXTERNAL or base[0] not in self.repo.pkgs:
                return EXTERNAL
            return self.repo.field_type(base, _text(name))
        return None

    def imported(self, name: str, at: int) -> bool:
        """Whether a name at byte `at` is a package. Go declares every name, so one
        that is not a local or package-level name here is an import, named or not. A
        local is in scope from after its declaration to the end of its block, so in
        `manifest, err := manifest.Load(name)` the call is still the package's."""
        if any(start <= at < end for start, end in self.scopes.get(name, ())):
            return False
        if name in self.ctx.imports:
            return True
        pkg = self.repo.pkgs[self.ctx.pkg]
        return not (name in pkg.vars or name in pkg.funcs or name in pkg.types)

    # -- calls ----------------------------------------------------------------

    def resolve(self, call) -> tuple[list, str]:
        """([(callee, callee_file, callee_line, _Def or None)], how) for a call."""
        key = (call.start_byte, call.end_byte)
        if key not in self.calls:
            self.calls[key] = ([], "unresolved")  # a cycle through type_of resolves nothing
            self.calls[key] = self._resolve(call)
        return self.calls[key]

    def _resolve(self, call) -> tuple[list, str]:
        f = call.child_by_field_name("function")
        while f is not None and f.type == "parenthesized_expression" and f.named_children:
            f = f.named_children[0]
        if f is None:
            return [], "unresolved"
        repo, ctx = self.repo, self.ctx
        if f.type == "identifier":
            name = _text(f)
            if name in self.binders:
                return [], "unresolved"  # a func value
            return self.in_package(ctx.pkg, name, ctx.dots)
        if f.type != "selector_expression":
            return [], "unresolved"
        operand, field_node = f.child_by_field_name("operand"), f.child_by_field_name("field")
        if operand is None or field_node is None:
            return [], "unresolved"
        name = _text(field_node)
        alias = _text(operand) if operand.type == "identifier" else None
        if alias is not None and self.imported(alias, operand.start_byte):
            path = ctx.imports.get(alias, alias)
            target = repo.pkg_of_import(path, ctx)
            if target is None:
                return [(f"{path}.{name}", None, None, None)], "type-resolved"
            return self.in_package(target, name, [], qualified=path)
        args = call.child_by_field_name("arguments")
        nargs = len([a for a in args.named_children if a.type != "comment"]) if args else 0
        return self.method(self.type_of(operand), name, nargs)

    def in_package(self, pkg_path: str, name: str, dots: list[str], qualified: str = ""):
        pkg = self.repo.pkgs.get(pkg_path, _Pkg())
        if name in pkg.funcs:
            return _to(pkg.funcs[name]), "type-resolved"
        if name in pkg.types:  # a conversion
            return [(f"{pkg_path}.{name}", None, None, None)], "type-resolved"
        if name in pkg.vars:
            return [], "unresolved"  # a func-valued variable
        for path in dots:
            target = self.repo.pkg_of_import(path, self.ctx)
            if target is None:
                return [(f"{path}.{name}", None, None, None)], "type-resolved"
            found, how = self.in_package(target, name, [])
            if found:
                return found, how
        if qualified:  # a repo package whose file declaring it is not analyzed (generated)
            return [(f"{qualified}.{name}", None, None, None)], "type-resolved"
        if name in BUILTIN_FUNCS or name in BUILTIN_TYPES:
            return [(f"builtin.{name}", None, None, None)], "type-resolved"
        return [], "unresolved"

    def method(self, ref: TypeRef | None, name: str, nargs: int) -> tuple[list, str]:
        repo = self.repo
        if ref == EXTERNAL:
            return [(None, None, None, None)], "type-resolved"
        ref = repo.canon(ref)
        if ref is not None:
            typ = repo.type(ref)
            if typ is not None and typ.kind == "interface":
                wanted = repo.iface_methods(ref) | {name}
                found = [
                    d
                    for owner, d in repo.by_method.get(name, [])
                    if wanted <= repo.method_names.get(owner, set())
                ]
                return (_to(found), "name-match") if found else ([], "unresolved")
            outside = ref  # a library or builtin type, or one declared in a generated file
            if typ is not None:
                defs, outside = self.promoted(ref, name, 0)
                if defs:
                    return _to(defs), "type-resolved"
                if outside is None and repo.field_type(ref, name) is not None:
                    return [], "unresolved"  # a func-valued field
                outside = outside or ref
            return [(f"{outside[0]}.{outside[1]}.{name}", None, None, None)], "type-resolved"
        # The receiver's type is not known: the one repo type with such a method.
        fits = [
            (owner, d)
            for owner, d in repo.by_method.get(name, [])
            if d.nparams == nargs or (d.variadic and nargs >= d.nparams - 1)
        ]
        owners = {owner for owner, _ in fits}
        if not fits:
            return [(None, None, None, None)], "type-resolved"
        if len(owners) == 1:
            return _to([d for _, d in fits]), "name-match"
        return [], "unresolved"

    def promoted(self, ref: TypeRef, name: str, depth: int):
        """(repo methods, or the first library type embedded on the way that may have it)."""
        pkg = self.repo.pkgs.get(ref[0])
        if pkg is None:
            return [], ref
        if (ref[1], name) in pkg.methods:
            return pkg.methods[(ref[1], name)], None
        typ = pkg.types.get(ref[1])
        outside = None
        if typ is not None and depth < MAX_EMBED:
            for e in typ.embedded:
                defs, out = self.promoted(e, name, depth + 1)
                if defs:
                    return defs, None
                outside = outside or out
        return [], outside


def _binder(type_node, vals: list, count: int, i: int):
    if type_node is not None:
        return ("type", type_node)
    if len(vals) == count:
        return ("value", vals[i], 0)
    if len(vals) == 1:
        return ("value", vals[0], i)
    return None


def _to(defs: list[_Def]) -> list:
    return [(d.qualname, d.file, d.line, d) for d in defs]


# ---------------------------------------------------------------------------
# Tables and edges, one file at a time
# ---------------------------------------------------------------------------


class _Offsets:
    """1-based line and code-point column of a byte offset, as rowan2.crossfile._Lines
    counts them for Go: lines end at \\n only."""

    def __init__(self, data: bytes):
        self.data = data

    def col(self, point: tuple[int, int], start: int) -> int:
        line_start = start - point[1]
        return len(self.data[line_start:start].decode("utf-8", errors="replace"))


def _file(repo: _Repo, rel: str) -> tuple[dict, list[CallEdge]]:
    data = opengrep.read_source(repo.root / rel, repo.root)
    # "stores" and "tools" stay empty: the shape resolve_ts._well_formed checks, but no Go
    # store or agent yet.
    table = {
        "file": rel,
        "funcs": [],
        "params": [],
        "calls": [],
        "returns": [],
        "spans": [],
        "stores": [],
        "tools": [],
    }
    table["variadic"], table["results"], table["assigns"] = [], [], []
    table["structs"] = []
    if data is None or rel not in repo.ctx:
        return table, []
    tree = repo.parser.parse(data).root_node
    off = _Offsets(data)
    ctx = repo.ctx[rel]
    used = set(repo.tops.get((rel, n.start_byte)) for n in tree.named_children) - {None}
    edges: list[CallEdge] = []
    # Pre-order, iteratively: a deep expression would overflow Python's recursion.
    # Each entry: node, the stack of enclosing function frames, the top-level scope.
    stack: list[tuple] = [(c, (), None) for c in reversed(tree.children)]
    while stack:
        node, frames, scope = stack.pop()
        t = node.type
        if t in _FUNCS and node.child_by_field_name("body") is not None:
            if scope is None:
                scope = _Scope(repo, ctx, node)
            frame = _frame(repo, ctx, node, frames, used, off)
            table["funcs"].append(
                [frame["qualname"], frame["name"], frame["line"], frame["cls"], frame["params"]]
            )
            table["params"] += [[start, frame["qualname"], name] for start, name in frame["starts"]]
            table["spans"].append([node.start_byte, node.end_byte, frame["qualname"]])
            if frame["variadic"]:
                table["variadic"].append(frame["qualname"])
            inner = (*frames, frame)
            children = [(c, frames if c.type != "block" else inner, scope) for c in node.children]
            stack.extend(reversed(children))
            continue
        if t == "return_statement" and frames:
            _returns(table, node, frames[-1])
        if t in ("short_var_declaration", "assignment_statement"):
            _assigns(table, node)
        if t == "call_expression":
            _call(table, edges, node, frames, scope, off, rel)
        if t == "composite_literal":
            _struct(table, node, repo, ctx)
        stack.extend((c, frames, scope) for c in reversed(node.children))
    return table, edges


def _frame(repo: _Repo, ctx: _Ctx, node, frames: tuple, used: set[str], off: _Offsets) -> dict:
    line = node.start_point[0] + 1
    cls = None
    if node.type == "func_literal":
        name = f"fn@{line}:{off.col(node.start_point, node.start_byte)}"
        outer = frames[-1]["qualname"] if frames else ctx.pkg
        qualname = _qualify(used, outer, name)
    else:
        name = _text(node.child_by_field_name("name"))
        qualname = repo.tops.get((ctx.rel, node.start_byte))
        if node.type == "method_declaration":
            recv = _params(node.child_by_field_name("receiver"))
            ref = _typeref(recv[0][1], ctx) if recv else None
            cls = ref[1] if ref is not None else None
        if qualname is None:  # a method on a type of another package: not callable
            qualname = _qualify(used, ctx.pkg, *([cls] if cls else []), name)
    params, starts, variadic = [], [], False
    plist = node.child_by_field_name("parameters")
    for d in plist.named_children if plist is not None else []:
        if d.type not in ("parameter_declaration", "variadic_parameter_declaration"):
            continue
        variadic = d.type.startswith("variadic")
        names = d.children_by_field_name("name")
        for n in names:
            params.append(_text(n))
            if _text(n) != "_":
                starts.append((n.start_byte, _text(n)))
        if not names:
            params.append("_")
    # Each result position that is an error value: what a caller assigns it to is
    # the error channel, not the value, so those returns are not followed.
    errors = [
        ref == ("builtin", "error") for ref in _results(node.child_by_field_name("result"), ctx)
    ]
    return {
        "qualname": qualname,
        "name": name,
        "line": line,
        "cls": cls,
        "params": params,
        "starts": starts,
        "variadic": variadic,
        "errors": errors,
    }


def _struct(table: dict, node, repo: _Repo, ctx: _Ctx) -> None:
    """A literal of a repo struct type, with the fields that type declares itself: one
    of them the literal leaves out is its zero value, not one promoted from an embedded
    field (Fields.value)."""
    kind = node.child_by_field_name("type")
    if kind is None or kind.type not in ("type_identifier", "qualified_type"):
        return
    typ = repo.type(repo.canon(_typeref(kind, ctx)))
    if typ is not None and typ.kind == "struct":
        table["structs"].append([node.start_byte, node.end_byte, sorted(typ.fields)])


def _returns(table: dict, node, frame: dict) -> None:
    values = next((c for c in node.named_children if c.type == "expression_list"), None)
    items = values.named_children if values is not None else []
    items = [v for v in items if v.type != "comment"]
    errors = frame["errors"]
    for i, v in enumerate(items):
        if len(items) == len(errors) and errors[i]:
            continue
        table["returns"].append([v.start_byte, v.end_byte, frame["qualname"]])
        if len(items) == len(errors):  # not one call handing on all its results
            table["results"].append([v.start_byte, v.end_byte, i])


def _assigns(table: dict, node) -> None:
    """Each name a multi-value call's results are assigned to, with its position:
    `a, err := f(x)` gives `a` f's first result and `err` its second."""
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if left is None or right is None:
        return
    names = [n for n in left.named_children if n.type != "comment"]
    values = [n for n in right.named_children if n.type != "comment"]
    if len(names) < 2 or len(values) != 1 or values[0].type != "call_expression":
        return
    call = values[0]
    for i, n in enumerate(names):
        if _text(n) != "_":
            table["assigns"].append([n.start_byte, n.end_byte, call.start_byte, call.end_byte, i])


def _call(table, edges, node, frames, scope, off: _Offsets, rel: str) -> None:
    f = _strip(node.child_by_field_name("function"))
    args_node = node.child_by_field_name("arguments")
    token = receiver = None
    at = f
    if f is not None and f.type == "identifier":
        token = at = f
    elif f is not None and f.type == "selector_expression":
        operand, field_node = f.child_by_field_name("operand"), f.child_by_field_name("field")
        if field_node is not None:
            token = at = field_node
        if operand is not None and operand.type == "identifier":
            receiver = _text(operand)
    if at is None:
        at = node
    line, col = at.start_point[0] + 1, off.col(at.start_point, at.start_byte)
    args = []
    for a in args_node.named_children if args_node is not None else []:
        if a.type != "comment":
            args.append([a.start_byte, a.end_byte])
    name = _text(token) if token is not None else None
    table["calls"].append([node.start_byte, node.end_byte, line, col, name, receiver, args, False])
    if not frames:
        return
    caller = frames[-1]["qualname"]
    targets, how = scope.resolve(node) if token is not None else ([], "unresolved")
    if not targets:
        edges.append(CallEdge(caller, rel, line, col, None, None, None, "unresolved"))
    for callee, callee_file, callee_line, _ in targets:
        edges.append(CallEdge(caller, rel, line, col, callee, callee_file, callee_line, how))


# ---------------------------------------------------------------------------
# Entry point and cache
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Struct fields, for rowan2.crossfile
# ---------------------------------------------------------------------------
#
# Opengrep taints a whole composite literal when one field is tainted, and a field read
# of a tainted parameter as tainted as the parameter. So `fetch(&Req{Q: input, Model:
# loaded})` with a sink on `req.Model.URL` in fetch reads as if the input reached it.
# These facts let rowan2.crossfile follow the one field instead, where that is sound:
# the callee reads `p.F` and never changes p or p.F (nor hands p on, nor calls a method
# that may), and the caller passes a typed, keyed literal, or a name declared once from
# one and used nowhere else, whose F is then the only value the callee can read.


@dataclass
class _Uses:
    decls: list = field(default_factory=list)  # the nodes declaring the name
    writes: set[str] = field(default_factory=set)  # fields written; "" for the name itself
    bare: list = field(default_factory=list)  # other uses: handed on, copied, &name
    methods: list[tuple[int, int]] = field(default_factory=list)  # name.M(...): (line, col)
    # (field, start, end) of each path under name.field whose value may be shared
    # there (Fields._shared): a pointer, map or slice in it can change through the copy
    shared: list[tuple[str, int, int]] = field(default_factory=list)


# Expressions that reach into their operand: x.f, x[i], x[i:j], x.(T).
_PATH_STEPS = (
    "selector_expression",
    "index_expression",
    "slice_expression",
    "type_assertion_expression",
)


def _shares(uses: _Uses, field_name: str, sink: tuple[int, int] = (0, 0)) -> bool:
    """Whether a path under name.field_name may be shared other than as the sink."""
    return any(f == field_name and not (sink[0] <= a and b <= sink[1]) for f, a, b in uses.shared)


def _strip(node):
    """The expression under parentheses."""
    while node is not None and node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    return node


def _deref(node):
    """The expression under parentheses, & and *."""
    node = _strip(node)
    while node is not None and node.type == "unary_expression":
        if _text(node.child_by_field_name("operator")) not in ("&", "*"):
            break
        node = _strip(node.child_by_field_name("operand"))
    return node


class Fields:
    """Field facts of one Go file, parsed on first use. Offsets are bytes, as in the
    resolver's tables and Opengrep's answers."""

    def __init__(self, root: Path, rel: str):
        self.data = opengrep.read_source(Path(root) / rel, Path(root)) or b""
        self.parsed = None

    def tree(self):
        if self.parsed is None:
            tree = _parser().parse(self.data).root_node
            self.parsed = False if tree.has_error else tree
        return self.parsed or None

    def node(self, start: int, end: int):
        tree = self.tree()
        node = tree.descendant_for_byte_range(start, end) if tree is not None else None
        if node is None or (node.start_byte, node.end_byte) != (start, end):
            return None
        return node

    def func(self, start: int):
        tree = self.tree()
        node = tree.descendant_for_byte_range(start, start) if tree is not None else None
        while node is not None and not (node.type in _FUNCS and node.start_byte == start):
            node = node.parent
        return node

    def read(self, start: int, end: int, name: str) -> str | None:
        """F when the expression at start..end reads `name.F` (or a field of it, or
        through * and &), else None."""
        node, last = _deref(self.node(start, end)), None
        while node is not None and node.type == "selector_expression":
            last = node.child_by_field_name("field")
            node = _strip(node.child_by_field_name("operand"))
        if node is None or node.type != "identifier" or _text(node) != name or last is None:
            return None
        return _text(last)

    def uses(self, func, name: str) -> _Uses:
        out = _Uses()
        stack = [func]
        while stack:
            node = stack.pop()
            stack.extend(node.named_children)
            if node.type == "identifier" and _text(node) == name:
                self._use(node, out)
        return out

    def _use(self, node, out: _Uses) -> None:
        parent = node.parent
        kind = parent.type if parent is not None else ""
        if kind in ("parameter_declaration", "var_spec", "range_clause") or (
            kind == "expression_list"
            and parent.parent is not None
            and parent.parent.type == "short_var_declaration"
            and parent.parent.child_by_field_name("left") == parent
        ):
            out.decls.append(node)
        elif kind == "literal_element" and parent.parent.child_by_field_name("key") == parent:
            pass  # a key in a keyed literal: a field name, not the variable
        elif kind == "selector_expression" and parent.child_by_field_name("operand") == node:
            name = _text(parent.child_by_field_name("field"))
            up = parent.parent
            if up is not None and up.type == "call_expression":
                if up.child_by_field_name("function") == parent:
                    field_node = parent.child_by_field_name("field")
                    line_start = field_node.start_byte - field_node.start_point[1]
                    col = len(
                        self.data[line_start : field_node.start_byte].decode("utf-8", "replace")
                    )
                    out.methods.append((field_node.start_point[0] + 1, col))
                    return
            if self._written(parent):
                out.writes.add(name)
            elif (span := self._shared(parent)) is not None:
                out.shared.append((name, *span))
        elif self._written(node):
            out.writes.add("")
        else:
            out.bare.append(node)

    @staticmethod
    def _written(node) -> bool:
        """Whether the value at node (a name, or a field path under one) may change
        there: assigned, incremented, its address taken, or a method called on it."""
        top = node
        while top.parent is not None and (
            top.parent.type == "parenthesized_expression"
            or (top.parent.type in _PATH_STEPS and top.parent.child_by_field_name("operand") == top)
            or (
                top.parent.type == "unary_expression"
                and _text(top.parent.child_by_field_name("operator")) == "*"
            )
        ):
            top = top.parent
        up = top.parent
        if up is None:
            return False
        if up.type == "inc_dec_statement":
            return True
        if up.type == "unary_expression" and _text(up.child_by_field_name("operator")) == "&":
            return True
        if up.type == "call_expression" and up.child_by_field_name("function") == top:
            return top is not node  # a method on a field; a call of the name is a read
        if up.type == "expression_list" and up.parent is not None:
            stmt = up.parent
            return (
                stmt.type in ("assignment_statement", "range_clause")
                and stmt.child_by_field_name("left") == up
            )
        return False

    @staticmethod
    def _shared(node) -> tuple[int, int] | None:
        """The span of the path at node (a field under a name, or deeper) when its value
        may be shared there: copied to a variable, handed to a call, put in a literal,
        returned, sent or ranged over. None otherwise."""
        top = node
        while top.parent is not None and (
            top.parent.type == "parenthesized_expression"
            or (top.parent.type in _PATH_STEPS and top.parent.child_by_field_name("operand") == top)
            or (
                top.parent.type == "unary_expression"
                and _text(top.parent.child_by_field_name("operator")) == "*"
            )
        ):
            top = top.parent
        up = top.parent
        if up is not None and up.type in (
            "expression_list",
            "argument_list",
            "literal_element",
            "send_statement",
            "range_clause",
        ):
            return top.start_byte, top.end_byte
        return None

    def unchanged(self, func_start: int, name: str, field_name: str, sink: tuple[int, int]):
        """The (line, col) of the method calls on `name` when, in the function at
        func_start, `name` is declared once (its parameter), never written, handed on
        or its address taken, and its field `field_name` never written or shared but by
        the sink at `sink`: then the field keeps the value it came in with, provided
        those methods do not change it (receiver_kept). None otherwise."""
        func = self.func(func_start)
        if func is None:
            return None
        uses = self.uses(func, name)
        if len(uses.decls) != 1 or uses.bare or uses.writes & {"", field_name}:
            return None
        if _shares(uses, field_name, sink):
            return None
        return uses.methods

    def receiver_kept(self, func_start: int, field_name: str) -> bool:
        """Whether the method at func_start leaves its receiver's field `field_name` as
        it was: it calls no method on the receiver, never hands it on, and never writes
        or shares that field. A pointer receiver must write no field at all; a value
        receiver is a copy, but a pointer, map or slice in it is not."""
        func = self.func(func_start)
        recv = func.child_by_field_name("receiver") if func is not None else None
        if func is None or func.type != "method_declaration" or recv is None:
            return False
        decl = next((c for c in recv.named_children if c.type == "parameter_declaration"), None)
        if decl is None:
            return False
        names = decl.children_by_field_name("name")
        if not names or _text(names[0]) == "_":
            return True
        uses = self.uses(func, _text(names[0]))
        t_node = decl.child_by_field_name("type")
        while t_node is not None and t_node.type == "parenthesized_type" and t_node.named_children:
            t_node = t_node.named_children[0]
        if t_node is not None and t_node.type == "pointer_type":
            written = bool(uses.writes)
        else:
            written = bool(uses.writes & {"", field_name})
        return len(uses.decls) == 1 and not (
            uses.bare or uses.methods or written or _shares(uses, field_name)
        )

    def value(self, func_start: int, start: int, end: int, field_name: str):
        """(the literal's span, the span of the value it gives field `field_name` or
        None when it leaves the field out, the (line, col) of the method calls to check
        with receiver_kept), when the argument at start..end is a typed, keyed literal
        (or & of one), or a name declared once from such a literal and used nowhere but
        in this argument. None otherwise."""
        arg = self.node(start, end)
        node, methods = _deref(arg), []
        if node is not None and node.type == "identifier":
            func = self.func(func_start)
            uses = self.uses(func, _text(node)) if func is not None else _Uses()
            if len(uses.decls) != 1 or uses.writes & {"", field_name}:
                return None
            if _shares(uses, field_name):
                return None
            if [(b.start_byte, b.end_byte) for b in uses.bare] != [
                (node.start_byte, node.end_byte)
            ]:
                return None
            decl = uses.decls[0].parent
            if decl.type == "expression_list":
                decl = decl.parent
            lefts = decl.child_by_field_name("left") or decl
            values = decl.child_by_field_name("right") or decl.child_by_field_name("value")
            names = [c for c in lefts.named_children if c.type == "identifier"]
            exprs = values.named_children if values is not None else []
            if len(names) != 1 or len(exprs) != 1:
                return None
            node, methods = _deref(exprs[0]), uses.methods
        if node is None or node.type != "composite_literal":
            return None
        kind = node.child_by_field_name("type")
        body = node.child_by_field_name("body")
        if kind is None or kind.type not in ("type_identifier", "qualified_type") or body is None:
            return None
        found, lit = None, (node.start_byte, node.end_byte)
        for element in body.named_children:
            if element.type == "comment":
                continue
            if element.type != "keyed_element":
                return None  # positional: which field is which needs the type
            key = element.child_by_field_name("key")
            if key is not None and _text(key) == field_name:
                found = element.child_by_field_name("value")
        if found is None:
            return lit, None, methods  # zero, unless promoted from an embedded field
        inner = found.named_children[0] if found.named_children else None
        if inner is None or inner.type == "literal_value":
            return None  # an untyped literal, which Opengrep's field sinks do not match
        return lit, (inner.start_byte, inner.end_byte), methods


def resolve_calls(root: Path, cache: bool = True) -> tuple[list[CallEdge], dict[str, dict]]:
    """(edges, tables) for the Go files under root; tables in the shape
    rowan2.crossfile._index_ts reads, plus "variadic": the qualnames whose last
    parameter is variadic; "results": [start, end, position] of each return value
    whose result position is known; "assigns": [start, end, call start, call end,
    position] of each name a multi-value call's results are assigned to."""
    root = Path(root).resolve()
    files = opengrep.sources(root, {"go"})
    if not files:
        return [], {}
    store = _store(root) if cache else None
    env = _env(root, files) if store is not None else None
    if store is not None:
        old = _load(store, env, set(files))
        if old is not None:
            return old
    repo = _Repo(root, files)
    edges, tables = [], {}
    for rel in files:
        tables[rel], found = _file(repo, rel)
        edges += found
    edges.sort(key=_order)  # stable, as resolve_ts._edges sorts them back from the cache
    if store is not None:
        rows = [list(astuple(e)) for e in edges]
        _save(store, {"env": env, "edges": rows, "tables": tables})
    return edges, tables


RESOLVER = opengrep._source_hash(Path(__file__))


def _store(root: Path) -> Path | None:
    try:
        cache = _cache_dir().resolve()
    except (OSError, RuntimeError):
        return None
    if cache.is_relative_to(root):
        return None
    return cache / f"calls-go-{hashlib.sha256(str(root).encode()).hexdigest()[:32]}.json"


def _digest(root: Path, rel: str) -> str:
    data = opengrep.read_source(root / rel, root)
    return "-" if data is None else hashlib.sha256(data).hexdigest()


def skipped_modules(root: Path) -> list[str]:
    """The go.mod files governing root's .go files that had a replace directive left
    out: one past MAX_REPLACES, or one whose target is no path the OS takes."""
    files = opengrep.sources(Path(root).resolve(), {"go"})
    return _modules(Path(root).resolve(), {str(PurePosixPath(f).parent) for f in files}).skipped


def module_files(root: Path, files: list[str]) -> tuple[list[str], dict[str, dict[str, str]]]:
    """(the go.mod and go.sum files governing these .go files, the directory each of
    their local replace directives resolves to by go.mod directory and module): what
    the edges depend on besides the .go files. The second changes with no file changing
    when a symlink a replace names is retargeted."""
    mods = _modules(root, {str(PurePosixPath(f).parent) for f in files})
    return mods.files, mods.replaces


def _env(root: Path, files: list[str]) -> dict:
    """Everything the edges and tables depend on: the code, the grammar, every .go
    file, the go.mod and go.sum files governing them, and the module map they give
    (a replace target can change with no file changing: a retargeted symlink)."""
    mods = _modules(root, {str(PurePosixPath(f).parent) for f in files})
    try:
        sitter = importlib.metadata.version("tree-sitter")
    except importlib.metadata.PackageNotFoundError:
        sitter = "unknown"
    return {
        "format": CACHE_FORMAT,
        "resolver": RESOLVER,
        "grammar": [sitter, version()],
        "tree": {rel: _digest(root, rel) for rel in [*files, *mods.files]},
        "modules": [mods.roots, mods.prefixes, mods.replaces],
    }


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
    if not _well_formed(tables, files) or not all(_go_rows(t) for t in tables.values()):
        return None
    try:
        return _edges(rows, files), tables
    except ValueError:
        return None


def _go_rows(table: dict) -> bool:
    """Whether a table has the Go-only rows rowan2.crossfile._index_ts reads."""
    for name, width in (("results", 3), ("assigns", 5)):
        rows = table.get(name)
        if not isinstance(rows, list) or not all(
            isinstance(r, list) and len(r) == width and all(type(x) is int for x in r) for r in rows
        ):
            return False
    structs = table.get("structs")
    if not isinstance(structs, list) or not all(
        isinstance(r, list)
        and len(r) == 3
        and type(r[0]) is int
        and type(r[1]) is int
        and isinstance(r[2], list)
        and all(isinstance(f, str) for f in r[2])
        for r in structs
    ):
        return False
    variadic = table.get("variadic")
    return isinstance(variadic, list) and all(isinstance(q, str) for q in variadic)


if __name__ == "__main__":  # rowan2.resolve_go <root>: the edges, one per line
    for edge in resolve_calls(Path(sys.argv[1]))[0]:
        print(*astuple(edge))
