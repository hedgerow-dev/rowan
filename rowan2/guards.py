"""Guard check: drop findings whose sink sits behind an exiting guard on the
tainted value.

Opengrep sanitizers only see containment (the sink lexically inside the safe
branch). They cannot see the early-exit idiom, where the sink is a later
sibling of the check:

    def fetch(url):
        if url not in ALLOWED_URLS:
            return None
        return requests.get(url)   # safe, but Opengrep still flags it

This runs after Opengrep. For each finding it parses the sink's file, finds the
function enclosing the sink, and looks for an `if` that

  - dominates the sink: an earlier statement on the sink's actual control-flow
    path, never the other arm of an if/else or a loop the sink sits after
    (`_dominating`, ported from v1's rowan/analysis/dominance.py),
  - has a branch whose last statement exits (return, raise, continue, break,
    or a call to sys.exit, os.abort, exit, quit or abort). A `continue` or
    `break` guard that dominates the sink always shares the sink's loop,
    because dominance never looks inside a loop the sink is not in,
  - tests the tainted variable, or a variable copied from it one hop earlier,
    with one of the closed shapes in `_classify`, in the direction where the
    exiting branch is the one that rejects.

A branch picker (`if is_internal(u): ... else: fetch(u)`) is never a guard:
the sink is in the other arm, so the `if` does not dominate it, and if the
picked branch does not exit it is no guard either. A generic predicate
(`if not validate(x): return`) is reported as a candidate guard but does not
suppress. A helper that checks a value and returns it (`guarded`, asked by
rowan2.crossfile of each return value) protects its callers.

Ported from v1 rowan/analysis/guard_clause.py: the exit test, membership
polarity (allowlist `not in`, named blocklist `in`), the one-hop alias and the
reassignment check, the latter widened to cover loops that re-run the sink.
"""

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from rowan2.schema import Finding, FlowStep

_BLOCKLIST_NAME_RE = re.compile(r"(?i)block|deny|forbid|ban|reject")
_NORMALIZERS = frozenset({"realpath", "abspath", "normpath", "resolve", "Path", "join"})
# The calls that collapse `..`; a path prefix check means nothing without one.
_COLLAPSERS = frozenset({"realpath", "abspath", "normpath", "resolve"})
_SHAPE_METHODS = frozenset({"isdigit", "isalnum", "isidentifier"})
_SAFE_TYPES = frozenset({"int", "float", "bool", "complex"})
_EXIT_NAMES = frozenset({"exit", "quit", "abort"})
_EXIT_ATTRS = frozenset({("sys", "exit"), ("os", "abort"), ("os", "_exit"), ("flask", "abort")})
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
# A URL prefix that fixes the host: scheme, host, then the / that ends the host.
_URL_PREFIX = re.compile(r"(?i)^https?://[^/?#@\s]+/")
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


def filter_guarded(
    root: Path,
    findings: list[Finding],
    candidates: list[tuple[Finding, int]] | None = None,
) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (kept, suppressed), each in input order. A finding
    is suppressed when a closed-shape guard on its tainted variable dominates
    its sink. When `candidates` is given, each kept finding behind a generic
    predicate guard is appended to it with the guard's line."""
    repo = Repo(root)
    kept, suppressed = [], []
    for finding in findings:
        tree = repo.tree(finding.sink.file)
        kind, line = _check(repo, tree, finding.flow, finding.cwe) if tree else (None, 0)
        if kind == "candidate" and candidates is not None:
            candidates.append((finding, line))
        (suppressed if kind and kind != "candidate" else kept).append(finding)
    return kept, suppressed


def _parse(path: Path) -> ast.Module | None:
    try:
        return ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
        return None


class Repo:
    """Parsed files under a root, read once each, and the guard predicates
    they define."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.trees: dict[str, ast.Module | None] = {}
        self.predicates: dict[tuple, int | None] = {}
        self._files: list[str] | None = None

    def tree(self, rel: str) -> ast.Module | None:
        """The parsed module, or None for a file that is not Python source."""
        if rel not in self.trees:
            self.trees[rel] = _parse(self.root / rel) if rel.endswith(".py") else None
        return self.trees[rel]

    def predicate(self, rel: str, name: str, cwe: str) -> int | None:
        """The index of the positional parameter that function `name`, as seen
        from file `rel`, checks with a closed shape and returns True only when
        it passed:

            def is_path_inside(child, parent):
                return parent.resolve() in child.resolve().parents

        `if not is_path_inside(p, BASE): raise` is then a guard on p. The
        function is found in `rel` itself or through a `from M import name`
        there. Only a body that is one return of a closed shape counts."""
        key = (rel, name, cwe)
        if key not in self.predicates:
            self.predicates[key] = self._predicate(rel, name, cwe)
        return self.predicates[key]

    def _predicate(self, rel: str, name: str, cwe: str) -> int | None:
        found = self._find_def(rel, name)
        if found is None:
            return None
        home, func = found
        body = func.body
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
            body = body[1:]  # docstring
        if len(body) != 1 or not isinstance(body[0], ast.Return) or body[0].value is None:
            return None
        params = [a.arg for a in func.args.posonlyargs + func.args.args]
        consts = _module_strings(self.tree(home))
        rejects = ast.UnaryOp(op=ast.Not(), operand=body[0].value)
        for i, param in enumerate(params):
            collapsed = set() if cwe == "CWE-22" else None
            if _classify(rejects, _Ctx({param}, collapsed, cwe, consts)):
                return i
        return None

    def raiser(self, rel: str, name: str, cwe: str, depth: int = 0) -> frozenset[int]:
        """The positional parameters that function `name`, as seen from `rel`,
        raises on unless they pass a closed-shape check, on every path through it:

            def validate_in_root(root, path):
                resolved = path.resolve()
                if not resolved.is_relative_to(root.resolve()):
                    raise ValueError(path)

        A call `validate_in_root(ROOT, p)` as a statement is then a guard on p.
        The check may also be a call to another such function, inside a `try`
        whose handlers all raise again (translating the error), up to three
        functions deep."""
        key = ("raise", rel, name, cwe)
        if key not in self.predicates:
            self.predicates[key] = frozenset()  # a recursive function checks nothing
            self.predicates[key] = self._raiser(rel, name, cwe, depth)
        return self.predicates[key]

    def _raiser(self, rel: str, name: str, cwe: str, depth: int) -> frozenset[int]:
        found = self._find_def(rel, name)
        if found is None:
            return frozenset()
        home, func = found
        consts = _module_strings(self.tree(home))
        params = [a.arg for a in func.args.posonlyargs + func.args.args]
        return frozenset(
            i
            for i, param in enumerate(params)
            if self._checks(home, func.body, {param}, cwe, consts, depth)
        )

    def _checks(
        self, home: str, body: list[ast.stmt], names: set[str], cwe: str, consts, depth: int
    ) -> bool:
        """A statement in `body`, reached on every path, raises unless one of
        `names` passes a check. Names assigned from a normalizing call on one of
        them (`resolved = path.resolve()`) count too."""
        names = set(names)
        collapsed = set() if cwe == "CWE-22" else None
        for stmt in body:
            if any(isinstance(n, ast.Return) for n in ast.walk(stmt)):
                return False  # a path that returns before the check
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
                and isinstance(stmt.value, ast.Call)
                and _call_name(stmt.value) in _NORMALIZERS
                and _is_subject(stmt.value, names)
            ):
                names.add(stmt.targets[0].id)
                if collapsed is not None and _call_name(stmt.value) in _COLLAPSERS:
                    collapsed.add(stmt.targets[0].id)
                continue
            if isinstance(stmt, ast.If) and _raises(stmt.body):
                ctx = _Ctx(names, collapsed, cwe, consts, self, home)
                if _classify(stmt.test, ctx):
                    return True
            if self.checking_call(stmt, home, names, cwe, depth + 1):
                return True
            if (
                isinstance(stmt, ast.Try)
                and stmt.handlers
                and all(_raises(h.body) for h in stmt.handlers)
                and self._checks(home, stmt.body, names, cwe, consts, depth)
            ):
                return True
        return False

    def checking_call(
        self, stmt: ast.stmt, rel: str, names: set[str], cwe: str, depth: int
    ) -> bool:
        """`stmt` is a call, as a statement, to a function that raises unless the
        argument it gets from `names` passes a check (see raiser)."""
        if depth > 2 or not isinstance(stmt, ast.Expr):
            return False
        call = stmt.value.value if isinstance(stmt.value, ast.Await) else stmt.value
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)):
            return False
        checked = self.raiser(rel, call.func.id, cwe, depth)
        return any(i < len(call.args) and _is_subject(call.args[i], names) for i in checked)

    def _find_def(self, rel: str, name: str) -> tuple[str, ast.FunctionDef] | None:
        tree = self.tree(rel)
        if tree is None:
            return None
        for stmt in tree.body:
            if isinstance(stmt, ast.FunctionDef) and stmt.name == name:
                return rel, stmt
        for stmt in tree.body:
            if not isinstance(stmt, ast.ImportFrom):
                continue
            for alias in stmt.names:
                if (alias.asname or alias.name) != name:
                    continue
                home = self._module_file(rel, stmt.module or "", stmt.level)
                home_tree = self.tree(home) if home else None
                for node in home_tree.body if home_tree else []:
                    if isinstance(node, ast.FunctionDef) and node.name == alias.name:
                        return home, node
        return None

    def _module_file(self, rel: str, module: str, level: int) -> str | None:
        """The repo file a `from module import` in `rel` reads. An absolute module
        is matched by path suffix, since a package may sit under src/ or backend/."""
        parts = module.split(".") if module else []
        if level:
            base = Path(rel).parent
            for _ in range(level - 1):
                base = base.parent
            stem = base.joinpath(*parts).as_posix()
            options = [f"{stem}.py", f"{stem}/__init__.py"]
            return next((o for o in options if (self.root / o).is_file()), None)
        if self._files is None:
            self._files = sorted(
                p.relative_to(self.root).as_posix()
                for p in self.root.rglob("*.py")
                if not any(x.startswith(".") for x in p.relative_to(self.root).parts)
            )
        stem = "/".join(parts)
        for suffix in (f"{stem}.py", f"{stem}/__init__.py"):
            hits = [f for f in self._files if f == suffix or f.endswith("/" + suffix)]
            if len(hits) == 1:
                return hits[0]
        return None


def guarded(repo: Repo, flow: list[FlowStep], cwe: str) -> bool:
    """True when a closed-shape guard on the tainted variable dominates the flow's
    last step. rowan2.crossfile asks this of a flow that ends at a function's return
    value: a helper that exits unless the value passed a check, such as

        def resolve_in_workspace(p):
            real = os.path.realpath(os.path.join(ROOT, p))
            if not real.startswith(ROOT + os.sep):
                raise ValueError(p)
            return real

    hands its callers only checked values, so its result does not carry `p`."""
    tree = repo.tree(flow[-1].file)
    kind = _check(repo, tree, flow, cwe)[0] if tree else None
    return kind is not None and kind != "candidate"


def _check(repo: Repo, tree: ast.Module, flow: list[FlowStep], cwe: str) -> tuple[str | None, int]:
    """Return (guard kind or "candidate", guard line), or (None, 0)."""
    sink_line = flow[-1].line
    func = _enclosing_function(tree, sink_line)
    if func is None:
        return None, 0
    var = _sink_var(func, flow)
    if var is None:
        return None, 0
    found, dominating = _dominating(func.body, sink_line)
    if not found:
        return None, 0
    candidate = None
    consts = _module_strings(tree)

    def ctx_before(line: int) -> _Ctx:
        before = [s for s in dominating if s.end_lineno < line]
        names = {var} | _aliases(func, before, var, sink_line)
        collapsed = None
        if cwe == "CWE-22":
            collapsed = _collapsed(func, before, names, sink_line)
        return _Ctx(names, collapsed, cwe, consts, repo, flow[-1].file)

    for stmt in dominating:
        if isinstance(stmt, ast.Expr):
            names = ctx_before(stmt.lineno).names
            if repo.checking_call(stmt, flow[-1].file, names, cwe, 0) and not _reassigned(
                func, var, stmt.end_lineno, sink_line
            ):
                return "helper", stmt.lineno
            continue
        if not (isinstance(stmt, ast.If) and _exits(stmt.body)):
            continue
        ctx = ctx_before(stmt.lineno)
        kind = _classify(stmt.test, ctx)
        if kind and not _reassigned(func, var, stmt.end_lineno, sink_line):
            return kind, stmt.lineno
        if kind is None and candidate is None and _is_predicate(stmt.test, ctx.names):
            candidate = stmt.lineno
    # The sink inside the branch a check selects: `if is_inside(p, BASE): open(p)`.
    for stmt in _enclosing_ifs(func.body, sink_line):
        ctx = ctx_before(stmt.lineno)
        conjuncts = stmt.test.values if isinstance(stmt.test, ast.BoolOp) else [stmt.test]
        if isinstance(stmt.test, ast.BoolOp) and not isinstance(stmt.test.op, ast.And):
            continue
        for test in conjuncts:
            kind = _classify(ast.UnaryOp(op=ast.Not(), operand=test), ctx)
            if kind and not _reassigned(func, var, stmt.test.end_lineno, sink_line):
                return kind, stmt.lineno
    return ("candidate", candidate) if candidate else (None, 0)


def _enclosing_ifs(block: list[ast.stmt], sink_line: int) -> list[ast.If]:
    """The `if` statements whose true branch holds the sink, outermost first,
    on the sink's own path (the way _dominating walks)."""
    for stmt in block:
        if not stmt.lineno <= sink_line <= stmt.end_lineno:
            continue
        if isinstance(stmt, ast.If):
            if stmt.body[0].lineno <= sink_line <= stmt.body[-1].end_lineno:
                return [stmt, *_enclosing_ifs(stmt.body, sink_line)]
            return _enclosing_ifs(stmt.orelse, sink_line)
        subs: list[list[ast.stmt]] = []
        if isinstance(stmt, (*_LOOPS, ast.With, ast.AsyncWith)):
            subs = [stmt.body, getattr(stmt, "orelse", [])]
        elif isinstance(stmt, ast.Try):
            subs = [stmt.body, *(h.body for h in stmt.handlers), stmt.orelse, stmt.finalbody]
        for sub in subs:
            if sub and sub[0].lineno <= sink_line <= sub[-1].end_lineno:
                return _enclosing_ifs(sub, sink_line)
        return []
    return []


def _enclosing_function(tree: ast.AST, line: int) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    """The innermost function whose span contains `line`."""
    best = None
    for node in ast.walk(tree):
        if isinstance(node, _FUNCS) and node.lineno <= line <= node.end_lineno:
            if best is None or node.lineno > best.lineno:
                best = node
    return best


def _dominating(block: list[ast.stmt], sink_line: int) -> tuple[bool, list[ast.stmt]]:
    """Return (found, statements that run before the sink on its path): the
    earlier siblings in `block`, plus, recursively, the earlier siblings in
    whichever nested block holds the sink. A branch or loop that does not hold
    the sink is never looked into."""
    before: list[ast.stmt] = []
    for stmt in block:
        if not stmt.lineno <= sink_line <= stmt.end_lineno:
            before.append(stmt)
            continue
        nested: list[ast.stmt] = []
        if isinstance(stmt, (ast.If, *_LOOPS)):
            for sub in (stmt.body, stmt.orelse):
                found, inner = _dominating(sub, sink_line)
                if found:
                    nested = inner
                    break
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            _, nested = _dominating(stmt.body, sink_line)
        elif isinstance(stmt, ast.Try):
            for sub in (stmt.body, *(h.body for h in stmt.handlers), stmt.orelse, stmt.finalbody):
                found, inner = _dominating(sub, sink_line)
                if found:
                    nested = inner
                    break
        return True, before + nested
    return False, []


def _exits(body: list[ast.stmt]) -> bool:
    """The branch's last statement leaves: return, raise, continue, break, or
    an exit call such as sys.exit(1) or abort(403)."""
    last = body[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return True
    if not (isinstance(last, ast.Expr) and isinstance(last.value, ast.Call)):
        return False
    func = last.value.func
    if isinstance(func, ast.Name):
        return func.id in _EXIT_NAMES
    return (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and (func.value.id, func.attr) in _EXIT_ATTRS
    )


def _raises(body: list[ast.stmt]) -> bool:
    """The branch ends by raising or exiting the process, so the caller does not
    go on either (a return would)."""
    last = body[-1]
    return isinstance(last, ast.Raise) or (
        not isinstance(last, (ast.Return, ast.Continue, ast.Break)) and _exits(body)
    )


def _sink_var(func: ast.AST, flow: list[FlowStep]) -> str | None:
    """The tainted variable at the sink: the only local variable in the sink
    expression, and one the flow passed through. A sink expression with two
    locals may carry taint the guard does not cover, so it gets no variable."""
    sink = flow[-1]
    try:
        expr = ast.parse(sink.snippet.strip(), mode="eval")
    except SyntaxError:
        return None
    local = _locals(func)
    in_sink = {n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and n.id in local}
    if len(in_sink) != 1:
        return None
    var = in_sink.pop()
    on_flow = any(step.file == sink.file and step.snippet == var for step in flow[:-1])
    return var if on_flow or sink.snippet.strip() == var else None


def _locals(func: ast.AST) -> set[str]:
    args = func.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]
    names = {a.arg for a in params if a is not None}
    names |= {
        n.id for n in ast.walk(func) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
    }
    return names


def _aliases(func: ast.AST, before: list[ast.stmt], var: str, sink_line: int) -> set[str]:
    """Variables copied straight from `var` (`checked = var`) on the guard's
    path, with neither name assigned again before the sink."""
    out = set()
    for stmt in before:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Name)
            and stmt.value.id == var
        ):
            alias = stmt.targets[0].id
            if not _reassigned(func, alias, stmt.end_lineno, sink_line) and not _reassigned(
                func, var, stmt.end_lineno, sink_line
            ):
                out.add(alias)
    return out


def _collapsed(func: ast.AST, before: list[ast.stmt], names: set[str], sink_line: int) -> set[str]:
    """Names in `names` assigned from realpath, abspath, normpath or resolve()
    on the guard's path (`full = os.path.realpath(p)`) and not assigned again
    before the sink."""
    out = set()
    for stmt in before:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id in names
            and isinstance(stmt.value, ast.Call)
            and _call_name(stmt.value) in _COLLAPSERS
            and not _reassigned(func, stmt.targets[0].id, stmt.end_lineno, sink_line)
        ):
            out.add(stmt.targets[0].id)
    return out


def _reassigned(func: ast.AST, name: str, after: int, sink_line: int) -> bool:
    """True if `name` is stored to after line `after` and before the sink, or
    anywhere in a loop that starts after `after` and re-runs the sink.
    Line-based over the whole function, so a store in an unrelated branch also
    counts; that only keeps a finding, never drops one."""
    end = sink_line
    for node in ast.walk(func):
        if isinstance(node, _LOOPS) and after < node.lineno <= sink_line <= node.end_lineno:
            end = max(end, node.end_lineno)
    return any(
        isinstance(n, ast.Name)
        and isinstance(n.ctx, ast.Store)
        and n.id == name
        and after < n.lineno <= end
        and n.lineno != sink_line
        for n in ast.walk(func)
    )


# Guard shapes. Each recognizer gets the test with leading `not`s and a
# trailing `is None` folded into `negated`, and names the shape only when the
# exiting branch is the rejecting one.


@dataclass(frozen=True)
class _Ctx:
    names: set[str]  # the tainted variable and its aliases
    # None, or for a path finding the names whose value came from a call that
    # collapses `..`; a prefix check must then test one.
    collapsed: set[str] | None
    cwe: str
    consts: dict[str, str]  # module-level string constants
    repo: Repo | None = None  # to look up predicate helpers; None inside one
    file: str = ""  # the file the test is in


def _classify(test: ast.expr, ctx: _Ctx) -> str | None:
    names = ctx.names
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        # `if A or B: exit` means both A and B are false afterwards.
        for value in test.values:
            kind = _classify(value, ctx)
            if kind:
                return kind
        return None
    test, negated = _unwrap(test)
    if isinstance(test, ast.Compare):
        return (
            _membership(test, negated, names)
            or _commonpath(test, negated, ctx)
            or _in_parents(test, negated, ctx)
        )
    if not (negated and isinstance(test, ast.Call)):
        return None
    if _prefix(test, ctx):
        return "prefix"
    if _regex(test, ctx):
        return "regex"
    if _is_relative_to(test, ctx):
        return "containment"
    if _type_shape(test, names):
        return "type"
    if _helper_predicate(test, ctx):
        return "helper"
    return None


def _helper_predicate(call: ast.Call, ctx: _Ctx) -> bool:
    """`is_path_inside(x, BASE)`, a call to a repo function that Repo.predicate
    shows returns True only when the parameter x binds to passed a closed shape."""
    if ctx.repo is None or not isinstance(call.func, ast.Name):
        return False
    i = ctx.repo.predicate(ctx.file, call.func.id, ctx.cwe)
    return i is not None and i < len(call.args) and _is_subject(call.args[i], ctx.names)


def _is_collapsed(expr: ast.expr, ctx: _Ctx) -> bool:
    """For a path finding, the value has had `..` collapsed: a name assigned from
    realpath, abspath, normpath or resolve(), or such a call itself."""
    if ctx.collapsed is None:
        return True
    if isinstance(expr, ast.Name):
        return expr.id in ctx.collapsed
    return isinstance(expr, ast.Call) and _call_name(expr) in _COLLAPSERS


def _in_parents(test: ast.Compare, negated: bool, ctx: _Ctx) -> str | None:
    """`BASE not in p.parents` (exit), or `BASE in p.parents` in a predicate.
    For a path, p must have `..` collapsed: Path("/a/../etc").parents holds /a."""
    if not (len(test.ops) == 1 and isinstance(test.ops[0], (ast.In, ast.NotIn))):
        return None
    if isinstance(test.ops[0], ast.NotIn) == negated:
        return None
    side = test.comparators[0]
    if not (isinstance(side, ast.Attribute) and side.attr == "parents"):
        return None
    subject = side.value
    if _is_subject(subject, ctx.names) and _is_collapsed(subject, ctx):
        return "containment"
    return None


def _unwrap(test: ast.expr) -> tuple[ast.expr, bool]:
    negated = False
    while isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test, negated = test.operand, not negated
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Is)
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value is None
    ):
        test, negated = test.left, not negated
    return test, negated


def _membership(test: ast.Compare, negated: bool, names: set[str]) -> str | None:
    """`x not in ALLOWED` (an UPPER_CASE name or a literal collection), or
    `x in BLOCKED` for an UPPER_CASE name that says it is a blocklist. Exiting
    on `x in ALLOWED` sends the unknown values on, so it is not a guard."""
    if not (
        len(test.ops) == 1
        and isinstance(test.ops[0], (ast.In, ast.NotIn))
        and _is_subject(test.left, names)
    ):
        return None
    coll = test.comparators[0]
    rejects_unknown = isinstance(test.ops[0], ast.NotIn) != negated
    if rejects_unknown:
        literal = isinstance(coll, (ast.List, ast.Tuple, ast.Set)) and all(
            isinstance(e, ast.Constant) for e in coll.elts
        )
        return "membership" if literal or _is_upper_name(coll) else None
    named_blocklist = _is_upper_name(coll) and _BLOCKLIST_NAME_RE.search(coll.id)
    return "membership" if named_blocklist else None


def _commonpath(test: ast.Compare, negated: bool, ctx: _Ctx) -> str | None:
    """`commonpath([base, x]) != base`, or `not (... == base)`. commonpath does
    not collapse `..`, so for a path x must have been collapsed."""
    if not (len(test.ops) == 1 and isinstance(test.ops[0], (ast.Eq, ast.NotEq))):
        return None
    if isinstance(test.ops[0], ast.NotEq) == negated:
        return None
    for side in (test.left, test.comparators[0]):
        if (
            isinstance(side, ast.Call)
            and _call_name(side) in ("commonpath", "commonprefix")
            and any(
                _is_subject(e, ctx.names) and _is_collapsed(e, ctx)
                for arg in side.args
                for e in (arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg])
            )
        ):
            return "containment"
    return None


def _prefix(call: ast.Call, ctx: _Ctx) -> bool:
    """`x.startswith(CONST)`, x possibly normalized first, for a path or a URL
    only. A prefix says nothing about the rest of a shell command, SQL text or
    code, and endswith never confines anything. The constant must end at a
    boundary: "/srv/data" also admits "/srv/data-evil", so a path prefix ends
    in a separator, and "https://api.example.com" also admits
    "https://api.example.com.evil.net", so a URL prefix needs the / after its
    host. For a path, "/srv/a/../etc".startswith("/srv/a/") is True, so x must
    have passed through realpath, abspath, normpath or resolve()."""
    if ctx.cwe not in ("CWE-22", "CWE-918"):
        return False
    if not (isinstance(call.func, ast.Attribute) and call.func.attr == "startswith"):
        return False
    subject = call.func.value
    if not (_is_collapsed(subject, ctx) and _is_subject(subject, ctx.names)):
        return False
    if len(call.args) != 1:
        return False
    arg = call.args[0]
    choices = arg.elts if isinstance(arg, ast.Tuple) and arg.elts else [arg]
    if ctx.cwe == "CWE-22":
        return all(_ends_with_sep(c, ctx.consts) for c in choices)
    return all(_URL_PREFIX.match(_str_value(c, ctx.consts) or "") for c in choices)


def _ends_with_sep(expr: ast.expr, consts: dict[str, str]) -> bool:
    """A constant whose last character is a path separator: a literal or
    module constant ending in / or \\, os.sep, or a sum ending in one."""
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _is_const(expr.left) and _ends_with_sep(expr.right, consts)
    if isinstance(expr, ast.Attribute) and expr.attr == "sep":
        return isinstance(expr.value, ast.Name) and expr.value.id == "os"
    return (_str_value(expr, consts) or "").endswith(("/", "\\"))


def _str_value(expr: ast.expr, consts: dict[str, str]) -> str | None:
    """The value of a string literal, a module string constant, or a sum of
    those; None when it is not known."""
    if isinstance(expr, ast.Constant):
        return expr.value if isinstance(expr.value, str) else None
    if isinstance(expr, ast.Name):
        return consts.get(expr.id)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left, right = _str_value(expr.left, consts), _str_value(expr.right, consts)
        return left + right if left is not None and right is not None else None
    return None


def _module_strings(tree: ast.Module) -> dict[str, str]:
    """Module-level names assigned a string literal exactly once."""
    out: dict[str, str] = {}
    twice = set()
    for stmt in tree.body:
        if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1):
            continue
        target = stmt.targets[0]
        if not isinstance(target, ast.Name):
            continue
        if target.id in out:
            twice.add(target.id)
        value = stmt.value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            out[target.id] = value.value
        else:
            twice.add(target.id)
    return {k: v for k, v in out.items() if k not in twice}


def _regex(call: ast.Call, ctx: _Ctx) -> bool:
    """A regex the whole value must match. `fullmatch` with a literal or
    UPPER_CASE pattern, re.fullmatch or COMPILED.fullmatch, always counts.
    `match` only anchors the start, and `search` anchors nothing, so re.match
    counts only with a literal pattern that ends in $ or \\Z, and re.search
    only with one that also starts with ^ or \\A: re.search(r"[a-z]+", x)
    passes "abc; rm -rf /". A compiled pattern's text is not in the call, so
    COMPILED.match and COMPILED.search do not count."""
    func = call.func
    if not (isinstance(func, ast.Attribute) and func.attr in ("match", "fullmatch", "search")):
        return False
    if not (isinstance(func.value, ast.Name) and func.value.id == "re"):
        return (
            func.attr == "fullmatch"
            and _is_upper_name(func.value)
            and bool(call.args)
            and _is_subject(call.args[0], ctx.names)
        )
    if not (len(call.args) >= 2 and _is_subject(call.args[1], ctx.names)):
        return False
    if func.attr == "fullmatch":
        return _is_const(call.args[0])
    pattern = _str_value(call.args[0], ctx.consts)
    if pattern is None:
        return False
    flags = len(call.args) > 2 or bool(call.keywords)
    return _anchored(pattern, func.attr == "search", flags)


def _anchored(pattern: str, need_start: bool, flags: bool) -> bool:
    """The pattern ends with an end anchor (and starts with a start anchor when
    need_start) at the top level. ^ and $ match at every line under
    re.MULTILINE, so with any flags or an inline (?m) only \\A and \\Z count.
    A top-level | gives each branch its own anchors, so it never counts."""
    if _top_level_alternation(pattern):
        return False
    weak_ok = not flags and not re.match(r"\(\?[a-zA-Z]*m", pattern)
    end = _ends_unescaped(pattern, "\\Z") or (weak_ok and _ends_unescaped(pattern, "$"))
    start = pattern.startswith("\\A") or (weak_ok and pattern.startswith("^"))
    return end and (start or not need_start)


def _ends_unescaped(pattern: str, token: str) -> bool:
    """The pattern ends with `token` and not with an escaped copy of it
    (an even number of backslashes before it)."""
    if not pattern.endswith(token):
        return False
    head = pattern[: -len(token)]
    return (len(head) - len(head.rstrip("\\"))) % 2 == 0


def _top_level_alternation(pattern: str) -> bool:
    depth, in_class, i = 0, False, 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            return True
        i += 1
    return False


def _is_relative_to(call: ast.Call, ctx: _Ctx) -> bool:
    """`p.is_relative_to(BASE)`. It compares path parts only, so for a path p
    must have `..` collapsed (resolve() first)."""
    return (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "is_relative_to"
        and _is_subject(call.func.value, ctx.names)
        and _is_collapsed(call.func.value, ctx)
    )


def _type_shape(call: ast.Call, names: set[str]) -> bool:
    """`x.isdigit()`, `isalnum()`, `isidentifier()`, or `isinstance(x, int)`
    with only numeric or bool types."""
    if isinstance(call.func, ast.Attribute):
        return call.func.attr in _SHAPE_METHODS and _is_subject(call.func.value, names)
    if not (isinstance(call.func, ast.Name) and call.func.id == "isinstance"):
        return False
    if len(call.args) != 2 or not _is_subject(call.args[0], names):
        return False
    kinds = call.args[1].elts if isinstance(call.args[1], ast.Tuple) else [call.args[1]]
    return all(isinstance(k, ast.Name) and k.id in _SAFE_TYPES for k in kinds)


def _is_predicate(test: ast.expr, names: set[str]) -> bool:
    """A call that is handed the variable, such as `validate(x)`."""
    values = test.values if isinstance(test, ast.BoolOp) else [test]
    for value in values:
        call, _ = _unwrap(value)
        if isinstance(call, ast.Call) and any(
            isinstance(a, ast.Name) and a.id in names
            for a in (*call.args, *(k.value for k in call.keywords))
        ):
            return True
    return False


def _is_subject(expr: ast.expr, names: set[str]) -> bool:
    """`x` itself, or x passed through realpath, abspath, normpath, join,
    Path(...) or .resolve()."""
    if isinstance(expr, ast.Name):
        return expr.id in names
    if not (isinstance(expr, ast.Call) and _call_name(expr) in _NORMALIZERS):
        return False
    if isinstance(expr.func, ast.Attribute) and expr.func.attr == "resolve":
        return _is_subject(expr.func.value, names)
    return any(_is_subject(a, names) for a in expr.args)


def _is_const(expr: ast.expr) -> bool:
    """A string literal, an UPPER_CASE name, os.sep, a sum of those, or a
    tuple of them."""
    if isinstance(expr, ast.Constant):
        return isinstance(expr.value, str)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _is_const(expr.left) and _is_const(expr.right)
    if isinstance(expr, ast.Tuple):
        return bool(expr.elts) and all(_is_const(e) for e in expr.elts)
    if isinstance(expr, ast.Attribute) and expr.attr == "sep":
        return isinstance(expr.value, ast.Name) and expr.value.id == "os"
    return _is_upper_name(expr)


def _is_upper_name(expr: ast.expr) -> bool:
    return isinstance(expr, ast.Name) and expr.id.isupper()


def _call_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None
