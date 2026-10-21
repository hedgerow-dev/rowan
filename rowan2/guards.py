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
suppress; helper guards need cross-file summaries.

Ported from v1 rowan/analysis/guard_clause.py: the exit test, membership
polarity (allowlist `not in`, named blocklist `in`), the one-hop alias and the
reassignment check, the latter widened to cover loops that re-run the sink.
"""

import ast
import re
from pathlib import Path

from rowan2.schema import Finding

_BLOCKLIST_NAME_RE = re.compile(r"(?i)block|deny|forbid|ban|reject")
_NORMALIZERS = frozenset({"realpath", "abspath", "normpath", "resolve", "Path", "join"})
# The calls that collapse `..`; a path prefix check means nothing without one.
_COLLAPSERS = frozenset({"realpath", "abspath", "normpath", "resolve"})
_SHAPE_METHODS = frozenset({"isdigit", "isalnum", "isidentifier"})
_SAFE_TYPES = frozenset({"int", "float", "bool", "complex"})
_EXIT_NAMES = frozenset({"exit", "quit", "abort"})
_EXIT_ATTRS = frozenset({("sys", "exit"), ("os", "abort"), ("os", "_exit"), ("flask", "abort")})
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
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
    trees: dict[str, ast.Module | None] = {}
    kept, suppressed = [], []
    for finding in findings:
        path = finding.sink.file
        if path not in trees:
            trees[path] = _parse(Path(root) / path)
        tree = trees[path]
        kind, line = _check(tree, finding) if tree else (None, 0)
        if kind == "candidate" and candidates is not None:
            candidates.append((finding, line))
        (suppressed if kind and kind != "candidate" else kept).append(finding)
    return kept, suppressed


def _parse(path: Path) -> ast.Module | None:
    try:
        return ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
        return None


def _check(tree: ast.Module, finding: Finding) -> tuple[str | None, int]:
    """Return (guard kind or "candidate", guard line), or (None, 0)."""
    sink_line = finding.sink.line
    func = _enclosing_function(tree, sink_line)
    if func is None:
        return None, 0
    var = _sink_var(func, finding)
    if var is None:
        return None, 0
    found, dominating = _dominating(func.body, sink_line)
    if not found:
        return None, 0
    candidate = None
    for i, stmt in enumerate(dominating):
        if not (isinstance(stmt, ast.If) and _exits(stmt.body)):
            continue
        names = {var} | _aliases(func, dominating[:i], var, sink_line)
        collapsed = None
        if finding.cwe == "CWE-22":
            collapsed = _collapsed(func, dominating[:i], names, sink_line)
        kind = _classify(stmt.test, names, collapsed)
        if kind and not _reassigned(func, var, stmt.end_lineno, sink_line):
            return kind, stmt.lineno
        if kind is None and candidate is None and _is_predicate(stmt.test, names):
            candidate = stmt.lineno
    return ("candidate", candidate) if candidate else (None, 0)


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


def _sink_var(func: ast.AST, finding: Finding) -> str | None:
    """The tainted variable at the sink: the only local variable in the sink
    expression, and one the flow passed through. A sink expression with two
    locals may carry taint the guard does not cover, so it gets no variable."""
    try:
        expr = ast.parse(finding.sink.snippet.strip(), mode="eval")
    except SyntaxError:
        return None
    local = _locals(func)
    in_sink = {n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and n.id in local}
    if len(in_sink) != 1:
        return None
    var = in_sink.pop()
    on_flow = any(
        step.file == finding.sink.file and step.snippet == var for step in finding.flow[:-1]
    )
    return var if on_flow or finding.sink.snippet.strip() == var else None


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


def _classify(test: ast.expr, names: set[str], collapsed: set[str] | None) -> str | None:
    """`collapsed` is None, or for a path finding the names whose value came
    from a call that collapses `..`; a prefix check must then test one."""
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        # `if A or B: exit` means both A and B are false afterwards.
        for value in test.values:
            kind = _classify(value, names, collapsed)
            if kind:
                return kind
        return None
    test, negated = _unwrap(test)
    if isinstance(test, ast.Compare):
        return _membership(test, negated, names) or _commonpath(test, negated, names)
    if not (negated and isinstance(test, ast.Call)):
        return None
    if _prefix(test, names, collapsed):
        return "prefix"
    if _regex(test, names):
        return "regex"
    if _is_relative_to(test, names):
        return "containment"
    if _type_shape(test, names):
        return "type"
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


def _commonpath(test: ast.Compare, negated: bool, names: set[str]) -> str | None:
    """`commonpath([base, x]) != base`, or `not (... == base)`."""
    if not (len(test.ops) == 1 and isinstance(test.ops[0], (ast.Eq, ast.NotEq))):
        return None
    if isinstance(test.ops[0], ast.NotEq) == negated:
        return None
    for side in (test.left, test.comparators[0]):
        if (
            isinstance(side, ast.Call)
            and _call_name(side) in ("commonpath", "commonprefix")
            and any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(side))
        ):
            return "containment"
    return None


def _prefix(call: ast.Call, names: set[str], collapsed: set[str] | None) -> bool:
    """`x.startswith(CONST)` or `endswith`, x possibly normalized first. For a
    path, "/srv/a/../etc".startswith("/srv/a") is True, so x must have passed
    through realpath, abspath, normpath or resolve()."""
    if not isinstance(call.func, ast.Attribute):
        return False
    subject = call.func.value
    if collapsed is not None:
        is_name = isinstance(subject, ast.Name)
        if not (subject.id in collapsed if is_name else _call_name(subject) in _COLLAPSERS):
            return False
    return (
        call.func.attr in ("startswith", "endswith")
        and _is_subject(subject, names)
        and len(call.args) == 1
        and _is_const(call.args[0])
    )


def _regex(call: ast.Call, names: set[str]) -> bool:
    """`re.match(PATTERN, x)` (also fullmatch, search) with a literal or
    UPPER_CASE pattern, or `COMPILED.match(x)`."""
    func = call.func
    if not (isinstance(func, ast.Attribute) and func.attr in ("match", "fullmatch", "search")):
        return False
    if isinstance(func.value, ast.Name) and func.value.id == "re":
        return len(call.args) >= 2 and _is_const(call.args[0]) and _is_subject(call.args[1], names)
    return _is_upper_name(func.value) and bool(call.args) and _is_subject(call.args[0], names)


def _is_relative_to(call: ast.Call, names: set[str]) -> bool:
    return (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "is_relative_to"
        and _is_subject(call.func.value, names)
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
