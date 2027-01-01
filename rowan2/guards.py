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
rowan2.crossfile of each return value) protects its callers, and so does a helper
whose every true (or, in Go, nil) return passed a closed-shape check on the
parameter the value binds to (`if not valid_name(n): abort(400)`): Repo.predicate,
and for TypeScript, JavaScript and Go, _Foreign.helper through the call edges.

Ported from v1 rowan/analysis/guard_clause.py: the exit test, membership
polarity (allowlist `not in`; a blocklist proves nothing), the one-hop alias and the
reassignment check, the latter widened to cover loops that re-run the sink.

TypeScript, JavaScript and Go sinks get the same check on a language-neutral
form of each function (see the section at the end of this file).
"""

import ast
import contextlib
import functools
import itertools
import re
import time
from dataclasses import dataclass, replace
from pathlib import Path

from rowan2 import opengrep, resolve_ts
from rowan2.guards_jvm import JVM_EXTS, jvm_facts
from rowan2.resolve_py import CallEdge
from rowan2.schema import EvidenceTier, Finding, FlowStep, StepKind

# Calls that name the same file as their one argument. A join is not one: join(BASE, x)
# names a file under BASE, x one under the working directory (_join_base).
_NORMALIZERS = frozenset({"realpath", "abspath", "normpath", "normcase", "resolve", "Path"})
_PATH_MODULES = frozenset({"path", "posixpath", "ntpath"})  # os.path and its kin
# The calls that collapse `..`; a path prefix check means nothing without one.
_COLLAPSERS = frozenset({"realpath", "abspath", "normpath", "resolve"})
# Of those, the ones that also make the path absolute, so a later join keeps it.
_ABSOLUTE = frozenset({"realpath", "abspath", "resolve"})
_SHAPE_METHODS = frozenset({"isdigit", "isalnum", "isidentifier"})
_SAFE_TYPES = frozenset({"int", "float", "bool", "complex"})
_EXIT_NAMES = frozenset({"exit", "quit", "abort"})
_EXIT_ATTRS = frozenset({("sys", "exit"), ("os", "abort"), ("os", "_exit"), ("flask", "abort")})
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
# A URL prefix that fixes the host: scheme, host, then the / that ends the host.
_URL_PREFIX = re.compile(r"(?i)^https?://[^/?#@\s]+/")
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPOUND = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    getattr(ast, "TryStar", ast.Try),
    ast.Match,
    *_FUNCS,
    ast.ClassDef,
)
# Calls that make a literal into a collection; the first two are immutable.
_COLL_CALLS = ("frozenset", "tuple", "set", "list")
# What a mutable constant collection may be handed to or asked without changing.
_READ_CALLS = frozenset(
    {"len", "sorted", "list", "tuple", "set", "frozenset", "any", "all", "min", "max"}
    | {"enumerate", "repr", "str", "iter"}
)
_READ_METHODS = frozenset({"get", "keys", "values", "items", "copy", "index", "count"})
_DJANGO_URL_CHECKS = frozenset({"url_has_allowed_host_and_scheme", "is_safe_url"})


def filter_guarded(
    root: Path,
    findings: list[Finding],
    candidates: list[tuple[Finding, int]] | None = None,
    edges: list[CallEdge] | None = None,
    scanned: list[str] | None = None,
    guarded_out: list[tuple[Finding, str, str, int]] | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (kept, suppressed), each in input order. A finding
    is suppressed when a closed-shape guard on its tainted variable dominates
    its sink. When `candidates` is given, each kept finding behind a generic
    predicate guard is appended to it with the guard's line. When `guarded_out`
    is given, each finding suppressed by an actual security guard (never an FP
    filter such as _through_http_body, _shadowed_module, or http-options) is
    appended as (finding, guard_kind, guard_file, guard_line). `edges` are the
    TypeScript, JavaScript and Go call edges (rowan2.resolve_ts, rowan2.resolve_go):
    a call in a check there is a helper guard only through one of them. When
    `deadline` is reached, remaining findings are kept unchanged."""
    repo = Repo(root, scanned)
    foreign = _Foreign(root, findings, edges or [])
    kept, suppressed = [], []

    def record(finding: Finding, kind: str, line: int) -> None:
        if guarded_out is not None:
            guarded_out.append((finding, kind, finding.sink.file, line or finding.sink.line))

    for idx, finding in enumerate(findings):
        if deadline is not None and time.monotonic() >= deadline:
            kept.extend(findings[idx:])
            break
        if finding.sink.file.endswith(_FOREIGN_EXTS):
            facts = foreign.facts(finding.sink.file)
            try:
                kind, line = _ir_check(facts, finding, foreign) if facts else (None, 0)
            except (KeyError, IndexError, TypeError, ValueError, RecursionError):
                kind, line = None, 0  # a malformed or too deeply nested form keeps the finding
            if kind and kind != "http-options":
                record(finding, kind, line)
            (suppressed if kind else kept).append(finding)
            continue
        if _through_http_body(repo, finding.flow) or _shadowed_module(repo, finding):
            suppressed.append(finding)
            continue
        if finding.cwe == "CWE-88" and _after_option_terminator(repo, finding):
            record(finding, "option-terminator", finding.sink.line)
            suppressed.append(finding)
            continue
        tree = repo.tree(finding.sink.file)
        kind, line = _check(repo, tree, finding.flow, finding.cwe) if tree else (None, 0)
        if kind == "candidate" and candidates is not None:
            candidates.append((finding, line))
        if kind and kind != "candidate":
            record(finding, kind, line)
        (suppressed if kind and kind != "candidate" else kept).append(finding)
    return kept, suppressed


# HTTP clients: module functions, and names bound to a client object in the same
# function or module. A client with a base_url not written in the code is left out.
_HTTP_MODULES = frozenset({"requests", "httpx"})
_HTTP_CLIENTS = frozenset(
    {
        "requests.Session",
        "requests.session",
        "httpx.Client",
        "httpx.AsyncClient",
        "aiohttp.ClientSession",
    }
)
_HTTP_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
)
# Arguments that decide who answers, like the URL itself.
_HTTP_ROUTING = frozenset({"url", "proxies", "proxy", "base_url", "transport", "mounts"})


def _through_http_body(repo: "Repo", flow: list[FlowStep]) -> bool:
    """True when a Python flow passes through the answer of an HTTP request that it
    reached only through the body, params or headers, never the URL:

        addr = requests.post(CONTROLLER, json={"model": model}).json()["address"]

    The host the code chose answers, so what comes back is not the user's. The
    user's input in that request is no SSRF either: the URL is the sink, and it
    is not tainted. A reply that is a model's answer is its own llm_output
    source, so a prompt sent to a model and run as code is still reported."""
    for prev, step in itertools.pairwise(flow):
        if not step.file.endswith(".py") or step.kind != StepKind.propagate:
            continue
        tree = repo.tree(step.file)
        seeds = _snippet_names(prev.snippet)
        if tree is None or not seeds:
            continue
        for call in _http_calls(tree, step.line):
            if _is_result(tree, call, prev):
                continue  # the flow starts at the answer (a model's reply), not in the body
            # The trace may skip a local step (`body = {"input": prompt}`), so what the
            # flow reached here is everything bound from it in the function. More
            # names only make the URL count as tainted, which keeps the finding.
            names = _reach(_enclosing_function(tree, step.line) or tree, seeds)
            routing = [_url_arg(call), *(k.value for k in call.keywords if k.arg in _HTTP_ROUTING)]
            if any(names & _expr_names(a) for a in routing if a is not None):
                continue
            if _url_arg(call) is None or not any(names & _expr_names(a) for a in _call_args(call)):
                continue
            if _is_result(tree, call, step):
                return True
    return False


# The containers and queues a name spelled like an HTTP module may be built as and still
# be proven not to be one (_shadowed_module), by callee: `Queue()`, `collections.deque()`.
_CONTAINERS = frozenset(
    {"list", "dict", "set", "deque", "defaultdict", "OrderedDict", "Counter"}
    | {"Queue", "LifoQueue", "PriorityQueue", "SimpleQueue", "JoinableQueue"}
)
_CONTAINER_MODULES = frozenset({"", "queue", "asyncio", "collections", "multiprocessing"})
_DISPLAYS = (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)
# Names that can bind a module-level name without a visible assignment.
_REBINDERS = frozenset({"globals", "vars", "exec", "eval", "__import__", "import_module"})


def _shadowed_module(repo: "Repo", finding: Finding) -> bool:
    """True when every HTTP call on a Python SSRF sink's line goes through a name
    spelled like the requests or httpx module that is provably a container or queue
    there, as in LMCache's test server, which never imports requests:

        requests: Queue[tuple[str, str]] = Queue()
        ...
        requests.put((self.command, self.path))  # Queue.put, no request is sent

    Opengrep matches `requests.$METHOD(...)` by the name as written. The name is looked
    up as Python does (enclosing functions innermost first, class bodies skipped). It
    must be a function's local: a module-level name can be rebound from another module.
    Every binding in that function must build a container or queue (_CONTAINERS, or a
    list, dict or set display). Anything else keeps the finding:
    a parameter, None or another value, any import of the name in the file, a `global`
    or `nonlocal` of it, a star import, setattr, sys.modules or a _REBINDERS name."""
    step = finding.flow[-1]
    if finding.cwe != "CWE-918" or not step.file.endswith(".py"):
        return False
    tree = repo.tree(step.file)
    calls = _http_calls(tree, step.line) if tree else []
    if not calls or _may_rebind(tree):
        return False
    for call in calls:
        name = call.func.value.id
        if name not in _HTTP_MODULES or _declared(tree, name):
            return False
        scopes = sorted(
            (
                f
                for f in ast.walk(tree)
                if isinstance(f, _FUNCS) and f.lineno <= call.lineno <= f.end_lineno
            ),
            key=lambda f: (f.lineno, f.col_offset),
            reverse=True,
        )
        # Functions only: another module can rebind a module-level name
        # (`mod.requests = real_requests`), but not a function's local.
        kinds = (_container_binding(f, name) for f in scopes)
        if next((k for k in kinds if k is not None), False) is not True:
            return False
    return True


def _may_rebind(tree: ast.Module) -> bool:
    """The file may bind a name out of sight: a star import, setattr, sys.modules, or a
    use of globals, vars, exec, eval, __import__ or import_module."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
            return True
        if isinstance(node, ast.Name) and node.id in _REBINDERS | {"setattr"}:
            return True
        if isinstance(node, ast.Attribute) and (
            node.attr in _REBINDERS | {"setattr", "__setattr__"}
            or (node.attr == "modules" and isinstance(node.value, ast.Name))
        ):
            return True
    return False


def _declared(tree: ast.Module, name: str) -> bool:
    """The file imports `name`, or says `global name` or `nonlocal name`, anywhere."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return True
        if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
            (a.asname or a.name.split(".")[0]) == name for a in node.names
        ):
            return True
    return False


def _container_binding(scope: ast.AST, name: str) -> bool | None:
    """None when `scope` does not bind `name` itself; True when every binding of it there
    is an assignment of a container or queue; False for any other binding."""
    if not isinstance(scope, ast.Module):
        a = scope.args
        if any(
            p is not None and p.arg == name
            for p in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg]
        ):
            return False
    proven: set[int] = set()
    bound = False
    for node in _own_nodes(scope):
        targets = node.targets if isinstance(node, ast.Assign) else []
        targets = [node.target] if isinstance(node, ast.AnnAssign) else targets
        for t in targets:
            if isinstance(t, ast.Name) and t.id == name and _container(node.value):
                proven.add(id(t))
        captured = None
        if isinstance(node, (ast.MatchAs, ast.MatchStar, ast.ExceptHandler)):
            captured = node.name
        elif isinstance(node, ast.MatchMapping):
            captured = node.rest
        elif isinstance(node, (*_FUNCS, ast.ClassDef)):
            captured = node.name
        if captured == name:
            return False
        if isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load):
            bound = True
            if id(node) not in proven:
                return False
    return True if bound else None


def _container(value: ast.expr | None) -> bool:
    """A list, dict or set display, or a call of one of _CONTAINERS: `Queue()`,
    `queue.Queue(maxsize=8)`, `collections.deque()`."""
    if isinstance(value, _DISPLAYS):
        return True
    if not isinstance(value, ast.Call):
        return False
    module, _, tail = (_dotted(value.func) or "").rpartition(".")
    return tail in _CONTAINERS and module in _CONTAINER_MODULES


def _reach(scope: ast.AST, seeds: frozenset[str]) -> frozenset[str]:
    """`seeds` and every name the scope binds from them, in any order: assignments,
    augmented assignments, stores into a subscript or attribute of a name, and
    for and with targets."""
    names = set(seeds)
    pairs = []
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign):
            pairs += [(t, node.value) for t in node.targets]
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)) and node.value is not None:
            pairs.append((node.target, node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            pairs.append((node.target, node.iter))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            pairs += [(i.optional_vars, i.context_expr) for i in node.items if i.optional_vars]
    changed = True
    while changed:
        changed = False
        for target, value in pairs:
            if not names & _expr_names(value):
                continue
            while isinstance(target, (ast.Subscript, ast.Attribute)):
                target = target.value
            for n in _expr_names(target) - names:
                names.add(n)
                changed = True
    return frozenset(names)


def _snippet_names(snippet: str) -> frozenset[str]:
    try:
        return _expr_names(ast.parse(snippet.strip(), mode="eval").body)
    except SyntaxError:
        return frozenset()


def _expr_names(node: ast.AST) -> frozenset[str]:
    return frozenset(n.id for n in ast.walk(node) if isinstance(n, ast.Name))


def _call_args(call: ast.Call) -> list[ast.expr]:
    return [*call.args, *(k.value for k in call.keywords)]


def _url_arg(call: ast.Call) -> ast.expr | None:
    for k in call.keywords:
        if k.arg == "url":
            return k.value
    at = 1 if call.func.attr in ("request", "stream") else 0
    return call.args[at] if len(call.args) > at else None


def _http_calls(tree: ast.Module, line: int) -> list[ast.Call]:
    func = _enclosing_function(tree, line)
    clients = _client_names(tree) | (_client_names(func) if func else frozenset())
    return [
        n
        for n in ast.walk(func or tree)
        if isinstance(n, ast.Call)
        and n.lineno <= line <= (n.end_lineno or n.lineno)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr in _HTTP_METHODS
        and isinstance(n.func.value, ast.Name)
        and (n.func.value.id in _HTTP_MODULES or n.func.value.id in clients)
    ]


def _client_names(scope: ast.AST) -> frozenset[str]:
    """Names bound to an HTTP client object: `s = requests.Session()` or
    `with httpx.Client() as c`. Not one built with a base_url that is not a literal."""
    names = set()
    for node in ast.walk(scope):
        pairs = []
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            pairs.append((node.targets[0], node.value))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            pairs += [(i.optional_vars, i.context_expr) for i in node.items if i.optional_vars]
        for target, value in pairs:
            if (
                isinstance(target, ast.Name)
                and isinstance(value, ast.Call)
                and ast.unparse(value.func) in _HTTP_CLIENTS
                and not value.args
                and all(
                    k.arg not in _HTTP_ROUTING or isinstance(k.value, ast.Constant)
                    for k in value.keywords
                )
            ):
                names.add(target.id)
    return frozenset(names)


def _is_result(tree: ast.Module, call: ast.Call, step: FlowStep) -> bool:
    """The step is the call's answer: the call itself or an expression around it, or
    a name the line binds from one (`x = call(...)`, `with call(...) as x`)."""
    try:
        expr = ast.parse(step.snippet.strip(), mode="eval").body
    except SyntaxError:
        return False
    called = ast.unparse(call.func)
    if not isinstance(expr, ast.Name):
        return any(
            isinstance(n, ast.Call) and ast.unparse(n.func) == called and not _in_args(expr, n)
            for n in ast.walk(expr)
        )
    for node in ast.walk(tree):
        if getattr(node, "lineno", None) != step.line:
            continue
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == expr.id for t in targets):
                return _within(call, node.value)
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                v = item.optional_vars
                if isinstance(v, ast.Name) and v.id == expr.id and _within(call, item.context_expr):
                    return True
    return False


def _within(call: ast.Call, expr: ast.expr) -> bool:
    return any(n is call for n in ast.walk(expr))


def _in_args(outer: ast.expr, call: ast.Call) -> bool:
    """The call sits inside another call's arguments in this expression."""
    return any(
        isinstance(n, ast.Call) and n is not call and any(_within(call, a) for a in _call_args(n))
        for n in ast.walk(outer)
    )


_NEAR_MISS = "near-miss guard"


def with_near_misses(
    root: Path, findings: list[Finding], deadline: float | None = None
) -> list[Finding]:
    """The findings, each with a step before its sink for every check in its
    function that did not guard it (explain_near_misses), so every output shows why.
    A finding given again gets its steps worked out again, so an edited or removed
    guard does not keep the note it had. When `deadline` is reached, remaining
    findings are returned unchanged."""
    repo = Repo(Path(root))
    flows = [f for f in findings if f.evidence_tier == EvidenceTier.taint_flow]
    foreign = _Foreign(Path(root), flows, [])
    out: list[Finding] = []
    for idx, f in enumerate(findings):
        if deadline is not None and time.monotonic() >= deadline:
            out.extend(findings[idx:])
            break
        out.append(_with_near_misses(root, repo, foreign, f))
    return out


def _with_near_misses(root: Path, repo: "Repo", foreign: "_Foreign", finding: Finding) -> Finding:
    if finding.evidence_tier != EvidenceTier.taint_flow:
        return finding  # a pattern match has no flow for a guard to miss
    flow = [s for s in finding.flow if not (s.note or "").startswith(_NEAR_MISS)]
    if len(flow) != len(finding.flow):
        finding = finding.model_copy(update={"flow": flow})
    misses = explain_near_misses(root, finding, repo, foreign)
    if not misses:
        return finding
    data = opengrep.read_source(Path(root) / finding.sink.file, Path(root)) or b""
    lines = data.decode("utf-8", errors="replace").splitlines()
    steps = [
        FlowStep(
            file=finding.sink.file,
            line=m["line"],
            snippet=lines[m["line"] - 1].strip() if m["line"] <= len(lines) else "",
            kind=StepKind.propagate,
            note=f"{_NEAR_MISS} ({m['kind']}): {m['reason']}",
        )
        for m in misses
    ]
    return finding.model_copy(update={"flow": [*finding.flow[:-1], *steps, finding.flow[-1]]})


def guard_only_line_map(old_source: str, new_source: str) -> dict[int, int] | None:
    """If `new_source` differs from `old_source` only by early-exit `if` guards,
    return `{old_lineno: new_lineno}` for every statement/expression; else None."""
    try:
        old_tree = opengrep.parse_python(old_source)
        new_tree = opengrep.parse_python(new_source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    if old_tree is None or new_tree is None:
        return None
    _strip_guard_ifs(old_tree)
    _strip_guard_ifs(new_tree)
    if ast.dump(old_tree) != ast.dump(new_tree):
        return None
    line_map: dict[int, int] = {}
    for old_node, new_node in zip(ast.walk(old_tree), ast.walk(new_tree), strict=True):
        old_line = getattr(old_node, "lineno", None)
        new_line = getattr(new_node, "lineno", None)
        if old_line is None or new_line is None:
            continue
        line_map[old_line] = new_line
        # A node that kept its height moves as a block, so its continuation lines
        # (a closing parenthesis starts no node) move with it.
        old_end = getattr(old_node, "end_lineno", None) or old_line
        new_end = getattr(new_node, "end_lineno", None) or new_line
        if old_end - old_line == new_end - new_line:
            for k in range(1, old_end - old_line + 1):
                line_map.setdefault(old_line + k, new_line + k)
    return line_map


def _strip_guard_ifs(node: ast.AST) -> None:
    for field_name in ("body", "orelse", "finalbody"):
        stmts = getattr(node, field_name, None)
        if isinstance(stmts, list):
            kept = [s for s in stmts if not _is_pure_guard_if(s)]
            # Keep at least Pass so an emptied block stays valid AST structure
            setattr(
                node,
                field_name,
                kept or [ast.Pass(lineno=getattr(node, "lineno", 1), col_offset=0)],
            )
            for s in kept:
                _strip_guard_ifs(s)
    for handler in getattr(node, "handlers", []):
        _strip_guard_ifs(handler)
    for case in getattr(node, "cases", []):
        _strip_guard_ifs(case)


def _is_pure_guard_if(stmt: ast.AST) -> bool:
    if not (
        isinstance(stmt, ast.If) and not stmt.orelse and len(stmt.body) == 1 and _exits(stmt.body)
    ):
        return False
    if any(
        isinstance(n, (ast.NamedExpr, ast.Yield, ast.YieldFrom, ast.Await)) for n in ast.walk(stmt)
    ):
        return False
    last = stmt.body[0]
    if isinstance(last, ast.Return) and last.value is not None:
        if any(isinstance(n, ast.Call) for n in ast.walk(last.value)):
            return False
    return True


def explain_near_misses(
    root: Path, finding: Finding, repo: "Repo | None" = None, foreign: "_Foreign | None" = None
) -> list[dict]:
    """Why dominating or enclosing checks in the sink's function did not guard
    `finding`. Each entry is {"line": int, "kind": str, "reason": str}, ordered
    by line. A TypeScript, JavaScript or Go sink is read through `foreign`."""
    if not finding.flow:
        return []
    if finding.sink.file.endswith(_FOREIGN_EXTS):
        foreign = foreign or _Foreign(Path(root), [finding], [])
        facts = foreign.facts(finding.sink.file)
        try:
            return _ir_near_misses(facts, finding) if facts else []
        except (KeyError, IndexError, TypeError, ValueError, RecursionError):
            return []  # a malformed or too deeply nested form explains nothing
    if not finding.sink.file.endswith(".py"):
        return []
    repo = repo or Repo(Path(root))
    file = finding.sink.file
    tree = repo.tree(file)
    if tree is None:
        return []
    sink_line = finding.flow[-1].line
    func = _enclosing_function(tree, sink_line)
    if func is None:
        return []
    var = _sink_var(func, finding.flow)
    if var is None:
        return []
    found_dom, dominating = _dominating(func.body, sink_line)
    if not found_dom:
        return []
    colls = repo.constant_colls(file)
    joins = _sink_joins(finding.flow[-1].snippet, var)
    direct = _sink_direct(finding.flow[-1].snippet, var)
    consts = _module_strings(tree)
    local = _local_bindings(func)
    tainted = frozenset(
        s.snippet for s in finding.flow if s.file == file and s.snippet.isidentifier()
    )
    parsed = _parsed_urls(func, var)

    ctx_before = functools.partial(
        _ctx_before,
        repo,
        func,
        dominating,
        var,
        sink_line,
        finding.cwe,
        consts,
        colls,
        file,
        local,
        joins,
        direct,
        tainted,
    )

    out: list[dict] = []
    seen_lines: set[int] = set()
    for stmt in dominating:
        ctx = ctx_before(stmt.lineno)
        held = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
        call = held.value if isinstance(held, ast.Await) else held
        if isinstance(call, ast.Call):
            callee = call.func
            if not (isinstance(callee, ast.Name) and callee.id in local):
                if repo.checking_call(stmt, file, ctx, 0) and _reassigned(
                    func, var, stmt.end_lineno, sink_line
                ):
                    out.append(
                        {
                            "line": stmt.lineno,
                            "kind": "reassigned-after-guard",
                            "reason": (
                                f"helper guard on '{var}' at line {stmt.lineno} does not hold "
                                f"because '{var}' is reassigned before line {sink_line}"
                            ),
                        }
                    )
                    seen_lines.add(stmt.lineno)
            continue
        if not isinstance(stmt, ast.If):
            continue
        if not _exits(stmt.body):
            # A check that would hold, but whose branch goes on to the sink. Not one
            # whose branch replaces the value (a fallback) or may leave on a nested path.
            if (
                not stmt.orelse
                and not _stores(stmt, var)
                and not any(isinstance(n, ast.stmt) and _exits([n]) for n in ast.walk(stmt))
                and _classify(stmt.test, ctx)
            ):
                out.append(
                    {
                        "line": stmt.lineno,
                        "kind": "non-exiting-branch",
                        "reason": (
                            f"check on '{var}' at line {stmt.lineno} does not return, raise "
                            f"or exit when it fails, so '{var}' still reaches line {sink_line}"
                        ),
                    }
                )
                seen_lines.add(stmt.lineno)
            continue
        kind = _classify(stmt.test, ctx)
        if kind and (
            _stores(stmt.test, var) or _reassigned(func, var, stmt.body[-1].end_lineno, sink_line)
        ):
            out.append(
                {
                    "line": stmt.lineno,
                    "kind": "reassigned-after-guard",
                    "reason": (
                        f"{kind} guard on '{var}' at line {stmt.lineno} does not hold "
                        f"because '{var}' is reassigned before line {sink_line}"
                    ),
                }
            )
            seen_lines.add(stmt.lineno)
        elif kind == "separator" and _decoded(finding.flow[-1].snippet, var):
            out.append(
                {
                    "line": stmt.lineno,
                    "kind": "decoded-at-sink",
                    "reason": (
                        f"separator guard on '{var}' at line {stmt.lineno} is bypassed "
                        f"because the sink decodes or transforms '{var}' at line {sink_line}"
                    ),
                }
            )
            seen_lines.add(stmt.lineno)
        elif kind is None:
            miss = _diagnose_test(stmt.test, stmt.lineno, var, sink_line, ctx, parsed)
            if miss is not None:
                out.append(miss)
                seen_lines.add(stmt.lineno)
    for stmt in _enclosing_ifs(func.body, sink_line):
        if stmt.lineno in seen_lines:
            continue
        ctx = ctx_before(stmt.lineno)
        neg = ast.UnaryOp(op=ast.Not(), operand=stmt.test)
        kind = _classify(neg, ctx)
        if kind and _reassigned(func, var, stmt.lineno - 1, sink_line):
            out.append(
                {
                    "line": stmt.lineno,
                    "kind": "reassigned-after-guard",
                    "reason": (
                        f"{kind} guard on '{var}' at line {stmt.lineno} does not hold "
                        f"because '{var}' is reassigned before line {sink_line}"
                    ),
                }
            )
        elif kind is None:
            miss = _diagnose_test(neg, stmt.lineno, var, sink_line, ctx, parsed)
            if miss is not None:
                out.append(miss)
    return sorted(out, key=lambda d: d["line"])


_URL_PARSERS = frozenset({"urlparse", "urlsplit"})
_URL_HOST_PARTS = frozenset({"hostname", "netloc", "host"})


def _parsed_urls(func: ast.AST, var: str) -> frozenset[str]:
    """The names `func` assigns from urlparse(var) or urlsplit(var)."""
    return frozenset(
        n.targets[0].id
        for n in ast.walk(func)
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
        and isinstance(n.value, ast.Call)
        and _call_name(n.value) in _URL_PARSERS
        and len(n.value.args) == 1
        and isinstance(n.value.args[0], ast.Name)
        and n.value.args[0].id == var
    )


def _scheme_only(test: ast.expr, names: frozenset[str], parsed: frozenset[str]) -> bool:
    """`test` reads the scheme of the parsed value and nothing of its host."""
    attrs = [n for n in ast.walk(test) if isinstance(n, ast.Attribute)]
    if any(a.attr in _URL_HOST_PARTS for a in attrs):
        return False
    for a in attrs:
        if a.attr != "scheme":
            continue
        base = a.value
        if isinstance(base, ast.Name) and base.id in parsed:
            return True
        if (
            isinstance(base, ast.Call)
            and _call_name(base) in _URL_PARSERS
            and len(base.args) == 1
            and isinstance(base.args[0], ast.Name)
            and base.args[0].id in names
        ):
            return True
    return False


def _diagnose_test(
    test: ast.expr,
    line: int,
    var: str,
    sink_line: int,
    ctx: "_Ctx",
    parsed: frozenset[str] = frozenset(),
) -> dict | None:
    """Identify why `test` (whose true branch exits) failed `_classify`."""
    if ctx.cwe == "CWE-22" and not ctx.direct:
        kind = _classify(test, replace(ctx, direct=True))
        if kind:
            return {
                "line": line,
                "kind": "mismatched-path-subject",
                "reason": (
                    f"containment check on '{var}' at line {line} checks '{var}' before "
                    f"joining, not the joined path read at line {sink_line}"
                ),
            }
    if ctx.cwe == "CWE-22" and ctx.collapsed is not None:
        kind = _classify(test, replace(ctx, direct=True, collapsed=None))
        if kind:
            return {
                "line": line,
                "kind": "uncollapsed-path",
                "reason": (
                    f"{kind} check on '{var}' at line {line} does not collapse '..' first "
                    "(normalize with os.path.realpath or Path.resolve before checking)"
                ),
            }
    inner, negated = _unwrap(test)
    if (
        negated
        and isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Attribute)
        and inner.func.attr == "startswith"
        and _is_subject(inner.func.value, ctx.names | ctx.jnames, ctx.joins, ctx.names)
    ):
        if ctx.cwe == "CWE-22":
            return {
                "line": line,
                "kind": "prefix-missing-separator",
                "reason": (
                    f"startswith check on '{var}' at line {line} lacks a trailing path "
                    "separator ('/' or os.sep) or constant base, allowing sibling-prefix bypass"
                ),
            }
        if ctx.cwe == "CWE-918":
            return {
                "line": line,
                "kind": "prefix-missing-separator",
                "reason": (
                    f"URL startswith check on '{var}' at line {line} lacks a trailing '/' "
                    "after the host, allowing host-suffix bypass"
                ),
            }
    if (
        isinstance(inner, ast.Compare)
        and len(inner.ops) == 1
        and isinstance(inner.ops[0], (ast.In, ast.NotIn))
        and _is_subject(inner.left, ctx.names)
    ):
        rejects_unknown = isinstance(inner.ops[0], ast.NotIn) != negated
        if not rejects_unknown:
            return {
                "line": line,
                "kind": "blocklist-membership",
                "reason": (
                    f"membership check on '{var}' at line {line} exits on a blocklist ('in') "
                    "instead of enforcing an allowlist ('not in')"
                ),
            }
        return {
            "line": line,
            "kind": "mutable-allowlist",
            "reason": (
                f"allowlist check on '{var}' at line {line} tests against a non-constant "
                "or mutable collection"
            ),
        }
    if (
        negated
        and isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Attribute)
        and inner.func.attr in ("match", "fullmatch", "search")
        and any(
            isinstance(n, ast.Name) and n.id in ctx.names for a in inner.args for n in ast.walk(a)
        )
    ):
        return {
            "line": line,
            "kind": "unanchored-regex",
            "reason": (
                f"regex check ({inner.func.attr}) on '{var}' at line {line} is not anchored "
                "to the full string (use re.fullmatch or \\A...\\Z without top-level alternation)"
            ),
        }
    if ctx.cwe == "CWE-22":
        seen: dict[str, set[str]] = {}
        for fact, value in _facts(test, False):
            if value:
                continue
            if (
                isinstance(fact, ast.Compare)
                and len(fact.ops) == 1
                and isinstance(fact.ops[0], ast.In)
                and isinstance(fact.comparators[0], ast.Name)
                and fact.comparators[0].id in ctx.names
                and isinstance(fact.left, ast.Constant)
                and fact.left.value in ("/", "\\", "..")
            ):
                seen.setdefault(fact.comparators[0].id, set()).add(fact.left.value)
            elif (
                isinstance(fact, ast.Call)
                and isinstance(fact.func, ast.Attribute)
                and fact.func.attr == "startswith"
                and isinstance(fact.func.value, ast.Name)
                and fact.func.value.id in ctx.names
                and len(fact.args) == 1
                and isinstance(fact.args[0], ast.Constant)
                and fact.args[0].value == "."
            ):
                seen.setdefault(fact.func.value.id, set()).add("..")
        for blocked in seen.values():
            if blocked and blocked < {"/", "\\", ".."}:
                missing = sorted({"/", "\\", ".."} - blocked)
                return {
                    "line": line,
                    "kind": "partial-separator-check",
                    "reason": (
                        f"separator check on '{var}' at line {line} only blocks "
                        f"{sorted(blocked)}, leaving {missing} unblocked"
                    ),
                }
    if ctx.cwe == "CWE-918" and _scheme_only(test, frozenset(ctx.names), parsed):
        return {
            "line": line,
            "kind": "url-scheme-only",
            "reason": (
                f"URL check on '{var}' at line {line} restricts the scheme but not the "
                "host, so any host is still reachable"
            ),
        }
    if _is_predicate(test, ctx.names):
        return {
            "line": line,
            "kind": "unverified-predicate",
            "reason": (
                f"check on '{var}' at line {line} calls a predicate whose body is not "
                "a proven closed-shape guard"
            ),
        }
    return None


def _parse(root: Path, rel: str) -> ast.Module | None:
    data = opengrep.read_source(root / rel, root)
    try:
        return None if data is None else opengrep.parse_python(data.decode("utf-8"))
    except UnicodeDecodeError:
        return None


class Repo:
    """Parsed files under a root, read once each, and the guard predicates
    they define."""

    def __init__(self, root: Path, scanned: list[str] | None = None):
        self.root = Path(root)
        self.trees: dict[str, ast.Module | None] = {}
        self.predicates: dict[tuple, int | None] = {}
        self._files: list[str] | None = None
        self.colls: dict[str, frozenset[str]] = {}
        self._colls_active: set[str] = set()
        self.parents: dict[str, dict[int, ast.AST]] = {}
        self.texts: dict[str, str | None] = {}
        self.scanned: list[str] | None = scanned

    def tree(self, rel: str) -> ast.Module | None:
        """The parsed module, or None for a file that is not Python source."""
        if rel not in self.trees:
            self.trees[rel] = _parse(self.root, rel) if rel.endswith(".py") else None
        return self.trees[rel]

    def predicate(self, rel: str, name: str, cwe: str, direct: bool = True) -> int | None:
        """The index of the positional parameter that function `name`, as seen
        from file `rel`, checks with a closed shape and returns a true value only
        when it passed:

            def is_path_inside(child, parent):
                return parent.resolve() in child.resolve().parents

            def valid_name(name):
                if not re.fullmatch(r"[a-z]+", name):
                    return False
                return True

        `if not is_path_inside(p, BASE): raise` is then a guard on p. The
        function is found in `rel` itself or through a `from M import name`
        there (_find_def). Every return of a value that is not a false constant
        must be behind a guard on the parameter, by the rules _guard applies to a
        sink, or return a closed-shape check itself (_returns_checked). Checks
        inside the helper do not follow further helpers. With `direct` False the
        caller's sink reads something built from the argument, not the argument
        itself, so only checks that are not containment count (_same_value)."""
        key = (rel, name, cwe, direct)
        if key not in self.predicates:
            self.predicates[key] = self._predicate(rel, name, cwe, direct)
        return self.predicates[key]

    def _predicate(self, rel: str, name: str, cwe: str, direct: bool) -> int | None:
        found = self._find_def(rel, name)
        if found is None:
            return None
        home, func = found
        if not _plain(func, self.tree(home)):
            return None
        params = [a.arg for a in func.args.posonlyargs + func.args.args]
        consts = _module_strings(self.tree(home))
        colls = self.constant_colls(home)
        for i, param in enumerate(params):
            if _returns_checked(func, param, cwe, consts, colls, home, direct):
                return i
        return None

    def raiser(
        self,
        rel: str,
        name: str,
        cwe: str,
        depth: int = 0,
        direct: bool = True,
        method: int = 0,
        receiver: str = "self",
        allow_expanduser: bool = False,
    ) -> frozenset[int]:
        """The positional parameters that function `name`, as seen from `rel`,
        raises on unless they pass a closed-shape check, on every path through it:

            def validate_in_root(root, path):
                resolved = path.resolve()
                if not resolved.is_relative_to(root.resolve()):
                    raise ValueError(path)

        A call `validate_in_root(ROOT, p)` as a statement is then a guard on p.
        The check may also be a call to another such function, inside a `try`
        whose handlers all raise again (translating the error), up to three
        functions deep. `direct` as for predicate. A `method` line names the
        call `receiver.name(...)` on that line instead (_find_method), whose
        parameters are counted after the one the receiver binds to, if any.
        With `allow_expanduser`, `.expanduser()` is allowed inside a check only
        when the caller has already proven the argument is absolute."""
        key = ("raise", rel, name, cwe, direct, method, receiver, allow_expanduser)
        if key not in self.predicates:
            self.predicates[key] = frozenset()  # a recursive function checks nothing
            self.predicates[key] = self._raiser(
                rel, name, cwe, depth, direct, method, receiver, allow_expanduser
            )
        return self.predicates[key]

    def _raiser(
        self,
        rel: str,
        name: str,
        cwe: str,
        depth: int,
        direct: bool,
        method: int,
        receiver: str,
        allow_expanduser: bool = False,
    ) -> frozenset[int]:
        if method:
            found = self._find_method(rel, name, method, receiver)
        else:
            plain = self._find_def(rel, name)
            found = None if plain is None else (*plain, 0)
        if found is None:
            return frozenset()
        home, func, bound = found
        consts = _module_strings(self.tree(home))
        params = [a.arg for a in func.args.posonlyargs + func.args.args][bound:]
        return frozenset(
            i
            for i, param in enumerate(params)
            if self._checks(
                home,
                func.body,
                {param},
                cwe,
                consts,
                depth,
                direct,
                allow_expanduser=allow_expanduser,
            )
        )

    def _checks(
        self,
        home: str,
        body: list[ast.stmt],
        names: set[str],
        cwe: str,
        consts,
        depth: int,
        direct: bool,
        collapsed: set[str] | None = None,
        allow_expanduser: bool = False,
        abs_names: set[str] | None = None,
    ) -> bool:
        """A statement in `body`, reached on every path, raises unless one of
        `names` passes a check. Names assigned from a normalizing call on one of
        them (`resolved = path.resolve()`) count too."""
        names = set(names)
        collapsed = (
            set(collapsed) if collapsed is not None else (set() if cwe == "CWE-22" else None)
        )
        abs_names = set(abs_names) if abs_names is not None else set()
        tainted_names = set(names)
        colls = self.constant_colls(home)
        for stmt in _flatten_try(body, _raises):
            if any(isinstance(n, ast.Return) for n in ast.walk(stmt)):
                return False  # a path that returns before the check
            target = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target = stmt.targets[0]
            elif isinstance(stmt, ast.AnnAssign):
                target = stmt.target
            if isinstance(target, ast.Name) and isinstance(stmt.value, ast.Call):
                call_name = _call_name(stmt.value)
                is_norm = call_name in _NORMALIZERS and _is_subject(
                    stmt.value, names, allow_expanduser=allow_expanduser
                )
                is_exp = (
                    allow_expanduser
                    and call_name == "expanduser"
                    and _is_subject(stmt.value, names, allow_expanduser=True)
                )
                if is_norm or is_exp:
                    names.add(target.id)
                    tainted_names.add(target.id)
                    if is_norm and collapsed is not None and call_name in _COLLAPSERS:
                        collapsed.add(target.id)
                    elif collapsed is not None:
                        collapsed.discard(target.id)
                    if is_norm and call_name in _ABSOLUTE:
                        abs_names.add(target.id)
                    else:
                        abs_names.discard(target.id)
                    continue
            ctx = _Ctx(
                names,
                collapsed,
                cwe,
                consts,
                self,
                home,
                colls,
                direct=direct,
                absolute=frozenset(abs_names),
                tainted=frozenset(tainted_names),
            )
            if (
                isinstance(stmt, ast.If)
                and _raises(stmt.body)
                and not (_bound_names(stmt.test) & names)
                and _classify(stmt.test, ctx)
            ):
                return True
            if _is_relative_to_raise(stmt, ctx):
                return True
            if self.checking_call(stmt, home, ctx, depth + 1):
                return True
            if (
                isinstance(stmt, ast.Try)
                and stmt.handlers
                and not stmt.finalbody
                and all(_raises(h.body) for h in stmt.handlers)
                and not any(isinstance(n, ast.Return) for h in stmt.handlers for n in ast.walk(h))
                and self._checks(
                    home,
                    [*stmt.body, *stmt.orelse],
                    names,
                    cwe,
                    consts,
                    depth,
                    direct,
                    collapsed,
                    allow_expanduser=allow_expanduser,
                    abs_names=abs_names,
                )
            ):
                return True
            written = _bound_names(stmt)
            if written:
                names -= written
                if collapsed is not None:
                    collapsed -= written
                abs_names -= written
            if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and stmt.value:
                if _expr_names(stmt.value) & tainted_names:
                    tainted_names |= written
        return False

    def checking_call(self, stmt: ast.stmt, rel: str, ctx: "_Ctx", depth: int) -> bool:
        """`stmt` is a call, as a statement or the value of an assignment, to a
        function that raises unless the argument it gets from ctx's names passes a
        check (see raiser). An assignment to one of those names (`x = clean(x)`)
        is not one: x is then what the function returned, not what it checked."""
        if depth > 2 or not isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)):
            return False
        targets = stmt.targets if isinstance(stmt, ast.Assign) else []
        targets = [stmt.target] if isinstance(stmt, ast.AnnAssign) else targets
        if any(isinstance(n, ast.Name) and n.id in ctx.names for t in targets for n in ast.walk(t)):
            return False
        awaited = isinstance(stmt.value, ast.Await)
        call = stmt.value.value if awaited else stmt.value
        if not isinstance(call, ast.Call):
            return False
        func = call.func
        if isinstance(func, ast.Name):
            name, receiver = func.id, None
            found = self._find_def(rel, name)
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            name, receiver = func.attr, func.value.id
            found = self._find_method(rel, name, stmt.lineno, receiver)
        else:
            return False
        # An async function's body runs only when its call is awaited.
        if found is None or (isinstance(found[1], ast.AsyncFunctionDef) and not awaited):
            return False
        has_abs_arg = ctx.cwe == "CWE-22" and any(
            _is_absolute_arg(a, ctx.absolute) for a in call.args
        )
        for allow_expanduser in (False, True) if has_abs_arg else (False,):
            for direct in (True, False):
                if receiver is None:
                    checked = self.raiser(
                        rel, name, ctx.cwe, depth, direct, allow_expanduser=allow_expanduser
                    )
                else:
                    checked = self.raiser(
                        rel,
                        name,
                        ctx.cwe,
                        depth,
                        direct,
                        stmt.lineno,
                        receiver,
                        allow_expanduser=allow_expanduser,
                    )
                for i in checked:
                    if i >= len(call.args):
                        continue
                    if any(isinstance(a, ast.Starred) for a in call.args[: i + 1]):
                        continue
                    arg = call.args[i]
                    if allow_expanduser and not _is_absolute_arg(arg, ctx.absolute):
                        continue
                    if ctx.cwe == "CWE-22" and any(
                        isinstance(n, ast.Name) and n.id in (ctx.tainted | ctx.names)
                        for other in (
                            *(a for j, a in enumerate(call.args) if j != i),
                            *(k.value for k in call.keywords),
                        )
                        for n in ast.walk(other)
                    ):
                        continue
                    if _checked_arg(arg, ctx, direct):
                        return True
        return False

    def returning_path_cleaner(
        self, rel: str, name: str, method: int = 0, receiver: str = ""
    ) -> frozenset[int]:
        """Positional parameters of `name` for which every return in the function
        returns a local name that had both '/' and '\\' stripped (via uncounted
        literal .replace with no '/', '\\', or '.' in the replacement) and passed a
        raising containment check on `resolve(base / clean)` against the same
        untainted base."""
        key = ("cleaner", rel, name, method, receiver)
        if key not in self.predicates:
            self.predicates[key] = frozenset()
            self.predicates[key] = self._returning_path_cleaner(rel, name, method, receiver)
        return self.predicates[key]

    def _returning_path_cleaner(
        self, rel: str, name: str, method: int, receiver: str
    ) -> frozenset[int]:
        if method:
            found = self._find_method(rel, name, method, receiver)
        else:
            plain = self._find_def(rel, name)
            found = None if plain is None else (*plain, 0)
        if found is None:
            return frozenset()
        home, func, bound = found
        if not _exits(func.body):
            return frozenset()
        returns = [n for n in _own_nodes(func) if isinstance(n, ast.Return)]
        if not returns:
            return frozenset()
        consts = _module_strings(self.tree(home))
        params = [a.arg for a in func.args.posonlyargs + func.args.args][bound:]
        nonlocals = {
            n_name
            for n in ast.walk(func)
            if isinstance(n, (ast.Global, ast.Nonlocal))
            for n_name in n.names
        }
        dom_by_ret: list[tuple[ast.Return, list[ast.stmt]]] = []
        for ret in returns:
            if not isinstance(ret.value, ast.Name) or ret.value.id in nonlocals:
                return frozenset()
            found_dom, dominating = _dominating(func.body, ret.lineno)
            if not found_dom:
                return frozenset()
            dom_by_ret.append((ret, dominating))
        out = set()
        for i, param in enumerate(params):
            ok = True
            for ret, dominating in dom_by_ret:
                ret_name = ret.value.id
                clean_names, tainted = _stripped_cleaners(dominating, param, consts)
                if ret_name not in clean_names:
                    ok = False
                    break
                if not _has_joined_containment_raise(
                    self, home, func, dominating, ret_name, tainted, consts, ret.lineno
                ):
                    ok = False
                    break
            if ok:
                out.add(i)
        return frozenset(out)

    def cleaner_call(
        self,
        call: ast.Call,
        awaited: bool,
        rel: str,
        line: int,
        ctx: "_Ctx",
        bare_roots: frozenset[str] | set[str] = frozenset(),
    ) -> bool:
        """True when `call` invokes a `returning_path_cleaner` helper whose other
        arguments are all untainted, non-bare-root expressions (and contains no
        *args/**kwargs before or alongside the cleaned parameter)."""
        if ctx.cwe != "CWE-22":
            return False
        if any(kw.arg is None for kw in call.keywords):
            return False
        func_expr = call.func
        if isinstance(func_expr, ast.Name):
            if func_expr.id in ctx.local:
                return False
            name, receiver = func_expr.id, ""
            found = self._find_def(rel, name)
            method_line = 0
        elif isinstance(func_expr, ast.Attribute) and isinstance(func_expr.value, ast.Name):
            name, receiver = func_expr.attr, func_expr.value.id
            found = self._find_method(rel, name, line, receiver)
            method_line = line
        else:
            return False
        if found is None or (isinstance(found[1], ast.AsyncFunctionDef) and not awaited):
            return False
        checked = self.returning_path_cleaner(rel, name, method_line, receiver)
        for i in checked:
            if i >= len(call.args):
                continue
            if any(isinstance(a, ast.Starred) for a in call.args[: i + 1]):
                continue
            others = [
                *(a for j, a in enumerate(call.args) if j != i),
                *(k.value for k in call.keywords),
            ]
            if any(
                _is_bare_root_py(other, ctx.consts)
                or bool(_load_names(other) & (ctx.tainted | ctx.names | bare_roots))
                for other in others
            ):
                continue
            return True
        return False

    def _find_method(
        self, rel: str, name: str, line: int, receiver: str = "self"
    ) -> tuple[str, ast.FunctionDef, int] | None:
        """For a call `receiver.name(...)` on `line` of `rel`, the `def name` in the
        class whose method holds the call, and how many of its parameters the call
        binds before its own arguments. The receiver is self or cls, or the class by
        name. `self.name()` reaches a plain method (self binds the first parameter);
        any of them reaches a @classmethod (cls binds it) or a @staticmethod (nothing
        does). Another decorator, or a plain method called on cls or the class, is not
        followed: the arguments would not land where the body expects them. One the
        class inherits is not looked for, and a subclass may override it, so a check
        found there holds for this class's own instances."""
        tree = self.tree(rel)
        classes = [
            n
            for n in (ast.walk(tree) if tree else [])
            if isinstance(n, ast.ClassDef) and n.lineno <= line <= n.end_lineno
        ]
        if not classes:
            return None
        owner = max(classes, key=lambda c: c.lineno)
        if receiver not in ("self", "cls", owner.name):
            return None
        found = [s for s in owner.body if isinstance(s, _FUNCS) and s.name == name]
        if len(found) != 1:
            return None
        decorators = found[0].decorator_list
        if not decorators:
            return (rel, found[0], 1) if receiver == "self" else None
        kind = (
            decorators[0].id if len(decorators) == 1 and isinstance(decorators[0], ast.Name) else ""
        )
        if kind not in ("classmethod", "staticmethod") or _top_bindings(tree, kind):
            return None  # another decorator, or a module that rebinds the builtin
        return rel, found[0], 1 if kind == "classmethod" else 0

    def _find_def(self, rel: str, name: str) -> tuple[str, ast.FunctionDef] | None:
        """The module-level `def name` that `name` means in `rel`: one there, or
        one a `from M import name` there brings in. A name bound more than once
        at module level (`f = wrap(f)`) has no one definition."""
        tree = self.tree(rel)
        if tree is None:
            return None
        bound = _top_bindings(tree, name)
        if len(bound) != 1:
            return None
        stmt = bound[0]
        if isinstance(stmt, ast.FunctionDef):
            return rel, stmt
        if not isinstance(stmt, ast.ImportFrom):
            return None
        alias = next((a for a in stmt.names if (a.asname or a.name) == name), None)
        home = self._module_file(rel, stmt.module or "", stmt.level) if alias else None
        home_tree = self.tree(home) if home else None
        if home_tree is None:
            return None
        bound = _top_bindings(home_tree, alias.name)
        if len(bound) == 1 and isinstance(bound[0], ast.FunctionDef):
            return home, bound[0]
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
        if self.scanned is None:
            self.scanned = opengrep.discover(self.root, {"python"})[1]
        stem = "/".join(parts)
        for suffix in (f"{stem}.py", f"{stem}/__init__.py"):
            hits = [f for f in self.scanned if f == suffix or f.endswith("/" + suffix)]
            if len(hits) == 1:
                return hits[0]
        return None

    def constant_colls(self, rel: str) -> frozenset[str]:
        """The module-level names in `rel` bound to a literal collection of
        constants (a list, tuple, set or dict, or frozenset/tuple/set/list of
        one) that nothing changes: no other store of the name, and for a mutable
        one, no use but a read (`in`, iteration, len() and the like), in any
        Python file the scan covers that mentions the name. A file that names it
        but does not parse could change it, so it counts against."""
        if rel not in self.colls:
            self.colls[rel] = self._constant_colls(rel)
        return self.colls[rel]

    def _constant_colls(self, rel: str) -> frozenset[str]:
        if rel in self._colls_active:
            return frozenset()
        self._colls_active.add(rel)
        try:
            tree = self.tree(rel)
            found: dict[str, tuple[ast.Name, bool]] = {}
            imported: set[str] = set()
            for stmt in tree.body if tree else []:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                    target, value = stmt.targets[0], stmt.value
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                    target, value = stmt.target, stmt.value
                elif isinstance(stmt, ast.ImportFrom) and (stmt.module or stmt.level):
                    home = self._module_file(rel, stmt.module or "", stmt.level)
                    if (
                        home
                        and home != rel
                        and home not in self._colls_active
                        and (self.scanned is None or home in self.scanned)
                    ):
                        home_colls = self.constant_colls(home)
                        for alias in stmt.names:
                            if alias.name == "*":
                                continue
                            local = alias.asname or alias.name
                            if (
                                alias.name in home_colls
                                and len(_top_bindings(tree, local)) == 1
                                and (local == alias.name or self._only_read(local, None, False))
                            ):
                                imported.add(local)
                    continue
                else:
                    continue
                immutable = _literal_coll(value)
                if isinstance(target, ast.Name) and immutable is not None:
                    found[target.id] = (target, immutable)
            own = {
                name
                for name, (node, immutable) in found.items()
                if self._only_read(name, node, immutable)
            }
            return frozenset(own | imported)
        finally:
            self._colls_active.discard(rel)

    def constant_maps(self, rel: str) -> frozenset[str]:
        """The constant collections of `rel` (constant_colls) that are dicts whose
        values are constants too: a lookup in one gives a value the code fixed."""
        maps = set()
        for stmt in (self.tree(rel) or ast.Module(body=[])).body:
            target = (
                stmt.targets[0] if isinstance(stmt, ast.Assign) else getattr(stmt, "target", None)
            )
            value = getattr(stmt, "value", None)
            if (
                isinstance(target, ast.Name)
                and isinstance(value, ast.Dict)
                and all(isinstance(v, ast.Constant) for v in value.values)
            ):
                maps.add(target.id)
        return frozenset(maps) & self.constant_colls(rel)

    def _only_read(self, name: str, definition: ast.Name | None, immutable: bool) -> bool:
        if self.scanned is None:
            self.scanned = opengrep.discover(self.root, {"python"})[1]
        for rel in self.scanned:
            if rel not in self.texts:
                data = opengrep.read_source(self.root / rel, self.root)
                try:
                    self.texts[rel] = None if data is None else data.decode("utf-8")
                except UnicodeDecodeError:
                    self.texts[rel] = None
            text = self.texts[rel]
            if text is not None and name not in text:
                continue
            tree = self.tree(rel)
            if tree is None:
                return False
            if rel not in self.parents:
                self.parents[rel] = {
                    id(child): node
                    for node in ast.walk(tree)
                    for child in ast.iter_child_nodes(node)
                }
            parents = self.parents[rel]
            for node in ast.walk(tree):
                if node is definition:
                    continue
                if (
                    not immutable
                    and isinstance(node, ast.ImportFrom)
                    and any(a.name == name and a.asname and a.asname != name for a in node.names)
                ):
                    return False
                named = (isinstance(node, ast.Name) and node.id == name) or (
                    isinstance(node, ast.Attribute) and node.attr == name
                )
                if not named:
                    continue
                if not isinstance(node.ctx, ast.Load):
                    return False
                if not immutable and not _is_read(node, parents):
                    return False
        return True


def _top_bindings(tree: ast.Module, name: str) -> list[ast.stmt]:
    """The module-level statements that bind `name`: a def, class, import or
    store, in any block outside a function or class body, plus each function or
    class that says `global name`. A star import may bind it too."""
    out = []
    for stmt in tree.body:
        if isinstance(stmt, (*_FUNCS, ast.ClassDef)):
            if stmt.name == name or any(
                isinstance(n, ast.Global) and name in n.names for n in ast.walk(stmt)
            ):
                out.append(stmt)
            continue
        for node in ast.walk(stmt):
            if (
                (
                    isinstance(node, ast.Name)
                    and node.id == name
                    and not isinstance(node.ctx, ast.Load)
                )
                or (isinstance(node, (*_FUNCS, ast.ClassDef)) and node.name == name)
                or (isinstance(node, ast.Global) and name in node.names)
                or (
                    isinstance(node, (ast.Import, ast.ImportFrom))
                    and any((a.asname or a.name.split(".")[0]) in (name, "*") for a in node.names)
                )
            ):
                out.append(stmt)
                break
    return out


_CACHES = frozenset({"lru_cache", "cache"})


def _plain(func: ast.AST, tree: ast.Module) -> bool:
    """A call to `func` returns what its body returns: a plain def, not a
    generator, decorated by nothing but functools' caches (functools.cache, or
    `cache` imported from functools)."""
    for dec in func.decorator_list:
        name = _dotted(dec.func if isinstance(dec, ast.Call) else dec) or ""
        if name.startswith("functools."):
            name = name[len("functools.") :]
        elif _imported_name(tree, "functools", name) != name or len(_top_bindings(tree, name)) != 1:
            return False
        if name not in _CACHES:
            return False
    return isinstance(func, ast.FunctionDef) and not any(
        isinstance(n, (ast.Yield, ast.YieldFrom)) for n in _own_nodes(func)
    )


def _own_nodes(func: ast.AST):
    """The nodes of a function's body, not those of a function, lambda or class
    inside it."""
    stack = list(func.body)
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (*_FUNCS, ast.Lambda, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(node))


def _stores(func: ast.AST, name: str) -> int:
    """How many times `func` (closures included) may store to `name`; a
    `global` or `nonlocal` one counts as many."""
    count = 0
    for node in ast.walk(func):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return 1 << 30
        if isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load):
            count += 1
    return count


def _returns_checked(
    func: ast.AST,
    param: str,
    cwe: str,
    consts: dict[str, str],
    colls: frozenset[str],
    file: str,
    direct: bool = True,
) -> bool:
    """Every return of `func` that may give a true value either is a closed-shape
    check on `param` or sits behind one, by the rules a sink gets (_guard), and
    the body never stores to `param`. A false constant (False, None, 0, "") and a
    bare return give no pass. A return that shares its line with another
    statement is not told apart from it, so it fails."""
    if _stores(func, param):
        return False
    passing = [
        n
        for n in _own_nodes(func)
        if isinstance(n, ast.Return)
        and not (n.value is None or (isinstance(n.value, ast.Constant) and not n.value.value))
    ]
    if not passing:
        return False
    for ret in passing:
        on_line = [
            s
            for s in ast.walk(func)
            if isinstance(s, ast.stmt)
            and not isinstance(s, _COMPOUND)
            and s.lineno <= ret.lineno <= s.end_lineno
        ]
        if on_line != [ret]:
            return False
        kind = _guard(
            None, func, param, ret.lineno, cwe, consts, colls, file, ret.value, direct=direct
        )[0]
        if kind is None or kind == "candidate":
            return False
    return True


def _literal_coll(value: ast.expr) -> bool | None:
    """True for an immutable literal collection of constants (a tuple, or
    frozenset or tuple of a literal), False for a mutable one (list, set, dict,
    or set or list of a literal), None for anything else."""
    if (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Name)
        and value.func.id in _COLL_CALLS
        and len(value.args) == 1
        and not value.keywords
    ):
        if _literal_coll(value.args[0]) is None:
            return None
        return value.func.id in ("frozenset", "tuple")
    if isinstance(value, ast.Dict):
        elts = value.keys
    elif isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        elts = value.elts
    else:
        return None
    if not all(isinstance(e, ast.Constant) for e in elts):
        return None
    return isinstance(value, ast.Tuple)


def _is_read(node: ast.expr, parents: dict[int, ast.AST], depth: int = 0) -> bool:
    """`node` is only read where it stands: the right of `in`, iterated, handed
    to len() or a builtin like it, a read method (`.get(k)`), indexed, joined,
    formatted, or copied into a local name that is only read (_alias_read)."""
    parent = parents.get(id(node))
    if isinstance(parent, ast.Compare):
        return any(
            c is node and isinstance(op, (ast.In, ast.NotIn))
            for op, c in zip(parent.ops, parent.comparators, strict=True)
        )
    if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
        return parent.iter is node
    if isinstance(parent, ast.Call):
        func = parent.func
        return any(a is node for a in parent.args) and (
            (isinstance(func, ast.Name) and func.id in _READ_CALLS)
            or (isinstance(func, ast.Attribute) and func.attr == "join")
        )
    if isinstance(parent, ast.Attribute) and parent.attr in _READ_METHODS:
        call = parents.get(id(parent))
        return isinstance(call, ast.Call) and call.func is parent
    if isinstance(parent, ast.Subscript):
        return parent.value is node and isinstance(parent.ctx, ast.Load)
    if isinstance(parent, (ast.IfExp, ast.Assign)):
        return _alias_read(node, parents, depth)
    return isinstance(parent, ast.FormattedValue)


def _alias_read(node: ast.expr, parents: dict[int, ast.AST], depth: int) -> bool:
    """`node` is copied into a local name (`m = node`, or a branch of
    `m = node if c else OTHER`) that its function stores once and only reads."""
    up = parents.get(id(node))
    while isinstance(up, ast.IfExp) and up.test is not node:
        node, up = up, parents.get(id(up))
    if not (
        depth < 3
        and isinstance(up, ast.Assign)
        and up.value is node
        and len(up.targets) == 1
        and isinstance(up.targets[0], ast.Name)
    ):
        return False
    func = up
    while func is not None and not isinstance(func, _FUNCS):
        func = parents.get(id(func))
    name = up.targets[0].id
    if func is None or _stores(func, name) != 1:
        return False
    return all(
        _is_read(n, parents, depth + 1)
        for n in ast.walk(func)
        if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)
    )


def guarded(repo: Repo, flow: list[FlowStep], cwe: str, foreign: "_Foreign | None" = None) -> bool:
    """True when a closed-shape guard on the tainted variable dominates the flow's
    last step. rowan2.crossfile asks this of a flow that ends at a function's return
    value: a helper that exits unless the value passed a check, such as

        def resolve_in_workspace(p):
            real = os.path.realpath(os.path.join(ROOT, p))
            if not real.startswith(ROOT + os.sep):
                raise ValueError(p)
            return real

    hands its callers only checked values, so its result does not carry `p`.

    A containment check proves where the value points from here, and a caller
    may join it onto a base: join(BASE, p) escapes when realpath(p) was checked
    and p is "../../etc/passwd". So for a path it counts only when the helper
    returns an absolute path (realpath, abspath, resolve()), which a join keeps,
    or when the guard also holds wherever the value is used (a shape check)."""
    sink = flow[-1]
    if sink.file.endswith(_TS_EXTS):
        if foreign is None:
            return False
        facts = foreign.facts(sink.file)
        if not facts:
            return False
        try:
            return _ir_guarded(facts, flow, cwe, foreign)
        except (KeyError, IndexError, TypeError, ValueError, RecursionError):
            return False
    tree = repo.tree(sink.file)
    kind = _check(repo, tree, flow, cwe)[0] if tree else None
    # The receiver may decode a name with no "/" or ".." in it into one that has
    # them; a path built from such names ("built") it cannot.
    if kind is None or kind in ("candidate", "separator"):
        return False
    if cwe != "CWE-22" or _returns_absolute(tree, sink):
        return True
    kind = _check(repo, tree, flow, cwe, any_use=True)[0]
    return kind not in (None, "candidate", "separator")


def _unwrap_normcase(expr: ast.expr) -> ast.expr:
    while (
        isinstance(expr, ast.Call)
        and _call_name(expr) == "normcase"
        and len(expr.args) == 1
        and not expr.keywords
    ):
        expr = expr.args[0]
    return expr


def _unwrap_path(expr: ast.expr) -> ast.expr:
    while (
        isinstance(expr, ast.Call)
        and _call_name(expr) in ("str", "Path", "normcase")
        and len(expr.args) == 1
        and not expr.keywords
    ):
        expr = expr.args[0]
    return expr


def _is_call_in(expr: ast.expr | None, calls: frozenset[str], unwrap_path: bool = False) -> bool:
    if expr is None:
        return False
    expr = _unwrap_path(expr) if unwrap_path else _unwrap_normcase(expr)
    return isinstance(expr, ast.Call) and _call_name(expr) in calls


def _is_absolute_arg(expr: ast.expr, abs_names: frozenset[str]) -> bool:
    expr = _unwrap_path(expr)
    if isinstance(expr, ast.Name):
        return expr.id in abs_names
    return isinstance(expr, ast.Call) and _call_name(expr) in _ABSOLUTE


def _block_guarantees(
    stmts: list[ast.stmt], name: str, calls: frozenset[str], incoming: bool, set_line: int
) -> tuple[bool, bool, int]:
    """Return (exited, holds, set_line) after running `stmts` for `name`."""
    holds = incoming
    unwrap = calls == _ABSOLUTE
    for raw in stmts:
        for stmt in _completed(raw):
            if isinstance(stmt, ast.If):
                test_holds = False if name in _bound_names(stmt.test) else holds
                b_exit, b_holds, b_line = _block_guarantees(
                    stmt.body, name, calls, test_holds, set_line
                )
                e_exit, e_holds, e_line = _block_guarantees(
                    stmt.orelse, name, calls, test_holds, set_line
                )
                if b_exit and e_exit:
                    return True, False, 0
                if b_exit:
                    holds, set_line = e_holds, e_line
                elif e_exit:
                    holds, set_line = b_holds, b_line
                else:
                    holds = b_holds and e_holds
                    if holds and (b_line != set_line or e_line != set_line):
                        set_line = stmt.end_lineno
                continue
            if _exits([stmt]):
                return True, False, 0
            target = (
                stmt.targets[0] if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 else None
            )
            target = stmt.target if isinstance(stmt, ast.AnnAssign) else target
            if isinstance(target, ast.Name) and target.id == name:
                if stmt.value is not None:
                    holds = _is_call_in(stmt.value, calls, unwrap_path=unwrap)
                    if holds:
                        set_line = stmt.end_lineno
                continue
            if name in _bound_names(stmt):
                holds = False
    return False, holds, set_line


def _guaranteed_calls(
    func: ast.AST, stmts: list[ast.stmt], name: str, calls: frozenset[str], sink_line: int
) -> bool:
    """True when `name` is guaranteed on every path in `stmts` to hold a result
    of `calls` and is not reassigned before `sink_line`."""
    if any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names for n in ast.walk(func)):
        return False
    exited, holds, set_line = _block_guarantees(stmts, name, calls, False, 0)
    return not exited and holds and not _reassigned(func, name, set_line, sink_line)


def _returns_absolute(tree: ast.Module, step: FlowStep) -> bool:
    """The returned expression is realpath, abspath or resolve() of something, or
    a name guaranteed from one on the return's path and not assigned again, maybe
    inside str() or Path()."""
    try:
        expr = _unwrap_path(ast.parse(step.snippet.strip(), mode="eval").body)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    func = _enclosing_function(tree, step.line)
    if func is None:
        return False
    if isinstance(expr, ast.Call):
        return _call_name(expr) in _ABSOLUTE
    if not isinstance(expr, ast.Name):
        return False
    return _guaranteed_calls(
        func, _dominating(func.body, step.line)[1], expr.id, _ABSOLUTE, step.line
    )


def _check(
    repo: Repo, tree: ast.Module, flow: list[FlowStep], cwe: str, any_use: bool = False
) -> tuple[str | None, int]:
    """Return (guard kind or "candidate", guard line), or (None, 0). With
    `any_use`, only a guard that holds whatever the value is joined onto."""
    sink_line = flow[-1].line
    func = _enclosing_function(tree, sink_line)
    if func is None:
        return None, 0
    var = _sink_var(func, flow)
    if var is None:
        return None, 0
    colls = repo.constant_colls(flow[-1].file)
    if cwe in ("CWE-15", "CWE-915"):
        line = _allowlisted_keys(
            repo, tree, flow[-1].file, func, var, flow[-1].snippet, sink_line, colls
        )
        if line:
            return "allowlist", line
    if cwe == "CWE-915" and _is_schema_unpack(repo, tree, func, flow[-1].file, var, sink_line):
        return "schema_unpack", sink_line
    if cwe == "CWE-915" and _is_fixed_key_dict_unpack(func, var, sink_line):
        return "fixed_keys", sink_line
    line = _looked_up(func, var, flow[-1].snippet, sink_line, repo.constant_maps(flow[-1].file))
    if line:
        return "lookup", line
    joins = frozenset() if any_use else _sink_joins(flow[-1].snippet, var)
    direct = not any_use and _sink_direct(flow[-1].snippet, var)
    consts = _module_strings(tree)
    file = flow[-1].file
    # The names the value came through here: a base read from one confines nothing.
    tainted = frozenset(s.snippet for s in flow if s.file == file and s.snippet.isidentifier())
    found = _guard(
        repo,
        func,
        var,
        sink_line,
        cwe,
        consts,
        colls,
        file,
        joins=joins,
        direct=direct,
        tainted=tainted,
    )
    # No "/", "\\" or ".." in the value says nothing once a call decodes it at the
    # sink: open(join(BASE, unquote(name))) climbs with "%2e%2e%2f".
    if found[0] == "separator" and _decoded(flow[-1].snippet, var):
        found = (None, 0)
    if cwe == "CWE-22" and found[0] in (None, "candidate") and not _decoded(flow[-1].snippet, var):
        inline_line = _inline_cleaner_join(repo, func, var, sink_line, file, consts, colls, tainted)
        if inline_line:
            found = ("separator", inline_line)
    leaves = _origins(func, var, sink_line) if cwe == "CWE-22" else set()
    on_flow = any(step.file == file and step.snippet in leaves for step in flow)
    if found[0] not in (None, "candidate") or not on_flow:
        return found
    # A path built from checked names (`path = self._dir / f"{flow_id}.json"`): checks
    # on each name that hold wherever it is used (direct False) cover the path.
    kinds = [
        _guard(repo, func, name, sink_line, cwe, consts, colls, file, direct=False, tainted=tainted)
        for name in sorted(leaves)
    ]
    if not all(k[0] not in (None, "candidate") for k in kinds):
        return found
    if any(k[0] == "separator" for k in kinds) and _decoded(flow[-1].snippet, var):
        return None, 0
    if len(kinds) == 1 and _is_copy(func, var, sink_line):
        return kinds[0]
    return "built", kinds[-1][1]


def _is_bare_root_py(expr: ast.expr, consts: dict[str, str]) -> bool:
    if _only_seps(expr, consts):
        return True
    if isinstance(expr, ast.Call):
        if _call_name(expr) == "resolve" and isinstance(expr.func, ast.Attribute):
            return not expr.args and not expr.keywords and _is_bare_root_py(expr.func.value, consts)
        if _call_name(expr) in ("Path", "PurePath", "PurePosixPath") and len(expr.args) == 1:
            return not expr.keywords and _is_bare_root_py(expr.args[0], consts)
    return False


def _single_assign(stmt: ast.stmt) -> tuple[ast.Name, ast.expr] | None:
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        target, value = stmt.targets[0], stmt.value
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        target, value = stmt.target, stmt.value
    else:
        return None
    return (target, value) if isinstance(target, ast.Name) else None


def _unwrap_normalizer(expr: ast.expr, include_str: bool = False) -> ast.expr:
    while isinstance(expr, ast.Call):
        name = _call_name(expr)
        if name in _NORMALIZERS or (include_str and name == "str"):
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "resolve":
                if expr.args or expr.keywords:
                    break
                expr = expr.func.value
                continue
            if len(expr.args) == 1 and not expr.keywords:
                expr = expr.args[0]
                continue
        break
    return expr


def _split_join(expr: ast.expr) -> tuple[list[ast.expr], ast.expr] | None:
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        return [expr.left], expr.right
    if isinstance(expr, ast.Call) and _join_base(expr) is not None:
        return list(expr.args[:-1]), expr.args[-1]
    return None


def _load_names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}


def _safe_inline_base(expr: ast.expr) -> bool:
    """True when a base expression in `_inline_cleaner_join` contains no subscript
    or non-normalizer call (so external input like `request.args['dir']` cannot
    sneak in untainted)."""
    for node in ast.walk(expr):
        if isinstance(node, ast.Subscript):
            return False
        if isinstance(node, ast.Call) and _call_name(node) not in _NORMALIZERS:
            return False
    return True


def _local_bare_roots(before: list[ast.stmt], consts: dict[str, str]) -> set[str]:
    bare: set[str] = set()
    for stmt in before:
        pair = _single_assign(stmt)
        if pair is None:
            bare -= _bound_names(stmt)
            continue
        target, value = pair
        unwrapped = _unwrap_normalizer(value, include_str=True)
        if _is_bare_root_py(unwrapped, consts) or (
            isinstance(unwrapped, ast.Name) and unwrapped.id in bare
        ):
            bare.add(target.id)
        else:
            bare.discard(target.id)
    return bare


def _inline_cleaner_join(
    repo: Repo,
    func: ast.AST,
    var: str,
    sink_line: int,
    file: str,
    consts: dict[str, str],
    colls: frozenset[str],
    tainted: frozenset[str],
) -> int:
    """Line where `var` is assigned from `untainted_base / cleaner(...)` or
    `join(untainted_base, cleaner(...))` (optionally wrapped in resolve/Path),
    or 0."""
    found, dominating = _dominating(func.body, sink_line)
    if not found:
        return 0
    local = _local_bindings(func)
    for stmt in dominating:
        pair = _single_assign(stmt)
        if pair is None or pair[0].id != var:
            continue
        if _reassigned(func, var, stmt.end_lineno, sink_line):
            continue
        val = _unwrap_normalizer(pair[1])
        parts = _split_join(val)
        if parts is None:
            continue
        base_exprs, rhs = parts
        if len(base_exprs) != 1:
            continue
        base_expr = base_exprs[0]
        if not _safe_inline_base(base_expr) or _is_bare_root_py(base_expr, consts):
            continue
        awaited = isinstance(rhs, ast.Await)
        call = rhs.value if awaited else rhs
        if not isinstance(call, ast.Call):
            continue
        ctx = _ctx_before(
            repo,
            func,
            dominating,
            var,
            sink_line,
            "CWE-22",
            consts,
            colls,
            file,
            local,
            frozenset(),
            True,
            tainted,
            stmt.lineno,
        )
        before = [s for s in dominating if s.end_lineno < stmt.lineno]
        bare_roots = _local_bare_roots(before, consts)
        if _load_names(base_expr) & (ctx.tainted | bare_roots):
            continue
        if repo.cleaner_call(call, awaited, file, stmt.lineno, ctx, bare_roots):
            return stmt.lineno
    return 0


_CLEANER_PASSTHROUGH = frozenset({"strip", "lstrip", "rstrip", "lower", "upper"})


def _stripped_cleaners(
    before: list[ast.stmt], param: str, consts: dict[str, str]
) -> tuple[set[str], set[str]]:
    """Return (names guaranteed to have both '/' and '\\\\' stripped from `param`,
    all names tainted from `param`) after running `before`. Note: on Windows,
    drive-relative names like `C:` or `C:..` and `.`/`..`/empty strings are not
    filtered by separator removal alone."""
    seps: dict[str, set[str]] = {param: set()}
    tainted: set[str] = {param}

    def stripped_of(expr: ast.expr) -> set[str] | None:
        if isinstance(expr, ast.Name):
            return set(seps[expr.id]) if expr.id in seps else None
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            attr = expr.func.attr
            if attr == "replace" and len(expr.args) == 2 and not expr.keywords:
                old = _str_value(expr.args[0], consts)
                new = _str_value(expr.args[1], consts)
                inner = stripped_of(expr.func.value)
                if (
                    inner is not None
                    and old is not None
                    and new is not None
                    and not any(c in new for c in "/\\.")
                ):
                    if old in ("/", "\\"):
                        inner.add(old)
                    return inner
            elif (
                attr in _CLEANER_PASSTHROUGH
                and not expr.keywords
                and all(_str_value(a, consts) is not None for a in expr.args)
            ):
                return stripped_of(expr.func.value)
        return None

    for stmt in before:
        pair = _single_assign(stmt)
        if pair is not None:
            target, value = pair
            got = stripped_of(value)
            if got is not None:
                seps[target.id] = got
                tainted.add(target.id)
            else:
                seps.pop(target.id, None)
                if _expr_names(value) & tainted:
                    tainted.add(target.id)
        else:
            bound = _bound_names(stmt)
            if bound and (_load_names(stmt) & tainted):
                tainted |= bound
            for name in bound:
                seps.pop(name, None)
    return {n for n, found in seps.items() if found >= {"/", "\\"}}, tainted


def _base_key(expr: ast.expr, resolved_of: dict[str, str]) -> str:
    """Canonical dump of a base expression with normalizer wrappers stripped."""
    expr = _unwrap_normalizer(expr, include_str=True)
    if isinstance(expr, ast.Name) and expr.id in resolved_of:
        return resolved_of[expr.id]
    return ast.dump(expr)


def _has_joined_containment_raise(
    repo: Repo,
    home: str,
    func: ast.AST,
    before: list[ast.stmt],
    clean_name: str,
    tainted: set[str],
    consts: dict[str, str],
    ret_line: int,
) -> bool:
    """True when `before` builds a collapsed join of an untainted base and
    `clean_name` and runs a raising containment check against that same base,
    without reassigning `clean_name` or the base afterwards."""
    joined_vars: dict[str, tuple[str, frozenset[str]]] = {}
    final_vars: dict[str, tuple[str, frozenset[str]]] = {}
    resolved_of: dict[str, str] = {}
    abs_bases: set[str] = set()
    bare_roots: set[str] = set()
    tainted_all = set(tainted)

    def invalidate(names: set[str]) -> None:
        if not names:
            return
        for name in names:
            joined_vars.pop(name, None)
            final_vars.pop(name, None)
            resolved_of.pop(name, None)
            abs_bases.discard(name)
            bare_roots.discard(name)
        for store in (joined_vars, final_vars):
            stale = [k for k, (_, deps) in store.items() if deps & names]
            for k in stale:
                store.pop(k, None)

    def is_bare(expr: ast.expr) -> bool:
        unwrapped = _unwrap_normalizer(expr, include_str=True)
        if _is_bare_root_py(unwrapped, consts):
            return True
        return bool(_load_names(unwrapped) & bare_roots)

    def join_info(expr: ast.expr) -> tuple[str, frozenset[str]] | None:
        if isinstance(expr, ast.Name) and expr.id in joined_vars:
            bkey, deps = joined_vars[expr.id]
            return bkey, deps | {expr.id}
        parts = _split_join(expr)
        if parts is None:
            return None
        base_exprs, rhs = parts
        rhs_inner = _unwrap_path(rhs)
        if not (isinstance(rhs_inner, ast.Name) and rhs_inner.id == clean_name):
            return None
        if any(is_bare(b) for b in base_exprs):
            return None
        if any(_load_names(b) & tainted_all for b in base_exprs):
            return None
        bkey = (
            _base_key(base_exprs[0], resolved_of)
            if len(base_exprs) == 1
            else "|".join(_base_key(b, resolved_of) for b in base_exprs)
        )
        deps = frozenset({clean_name, *(n for b in base_exprs for n in _load_names(b))})
        return bkey, deps

    def collapsed_join_info(expr: ast.expr) -> tuple[str, frozenset[str]] | None:
        if not (isinstance(expr, ast.Call) and _call_name(expr) in _COLLAPSERS):
            return None
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "resolve":
            if expr.args or expr.keywords:
                return None
            return join_info(expr.func.value)
        if len(expr.args) == 1 and not expr.keywords:
            return join_info(expr.args[0])
        return None

    def check_base_matches(arg: ast.expr, expected_key: str) -> bool:
        if is_bare(arg):
            return False
        if _load_names(arg) & (tainted_all | set(final_vars) | set(joined_vars)):
            return False
        return _base_key(arg, resolved_of) == expected_key

    def containment_matches(test_or_stmt: ast.expr | ast.stmt) -> bool:
        for fname, (bkey, _) in final_vars.items():
            sub_ctx = _Ctx(
                {fname},
                {fname},
                "CWE-22",
                consts,
                repo,
                home,
                frozenset(),
                direct=True,
                bases=frozenset(abs_bases),
                tainted=frozenset(tainted_all | {fname}),
            )
            if isinstance(test_or_stmt, ast.stmt):
                if _is_relative_to_raise(test_or_stmt, sub_ctx):
                    call = test_or_stmt.value
                    if len(call.args) == 1 and check_base_matches(call.args[0], bkey):
                        return True
                continue
            unwrapped, negated = _unwrap(test_or_stmt)
            if (
                negated
                and isinstance(unwrapped, ast.Call)
                and _is_relative_to(unwrapped, sub_ctx)
                and len(unwrapped.args) == 1
                and not unwrapped.keywords
                and check_base_matches(unwrapped.args[0], bkey)
            ):
                return True
            if isinstance(unwrapped, ast.Compare) and _in_parents(unwrapped, negated, sub_ctx):
                if check_base_matches(unwrapped.left, bkey):
                    return True
            if isinstance(unwrapped, ast.Compare) and _commonpath(unwrapped, negated, sub_ctx):
                for side in (unwrapped.left, unwrapped.comparators[0]):
                    if isinstance(side, ast.Call) and _call_name(side) == "commonpath":
                        other = (
                            unwrapped.comparators[0] if side is unwrapped.left else unwrapped.left
                        )
                        if check_base_matches(other, bkey):
                            return True
            if (
                negated
                and isinstance(unwrapped, ast.Call)
                and _prefix(unwrapped, sub_ctx)
                and len(unwrapped.args) == 1
            ):
                arg = unwrapped.args[0]
                if (
                    isinstance(arg, ast.BinOp)
                    and isinstance(arg.op, ast.Add)
                    and _only_seps(arg.right, consts)
                    and check_base_matches(arg.left, bkey)
                ):
                    return True
        return False

    for stmt in before:
        if final_vars and (
            (isinstance(stmt, ast.If) and _raises(stmt.body) and containment_matches(stmt.test))
            or containment_matches(stmt)
        ):
            if not _reassigned(func, clean_name, stmt.end_lineno, ret_line):
                return True
        pair = _single_assign(stmt)
        if pair is not None:
            target, value = pair
            tname = target.id
            invalidate({tname})
            if (info := collapsed_join_info(value)) is not None:
                final_vars[tname] = info
                tainted_all.add(tname)
            elif (info := join_info(value)) is not None:
                joined_vars[tname] = info
                tainted_all.add(tname)
            elif _load_names(value) & (tainted_all | set(final_vars) | set(joined_vars)):
                tainted_all.add(tname)
            elif is_bare(value):
                bare_roots.add(tname)
            else:
                inner = _unwrap_path(value)
                if isinstance(inner, ast.Call) and _call_name(inner) in _ABSOLUTE:
                    abs_bases.add(tname)
                    resolved_of[tname] = _base_key(inner, resolved_of)
        else:
            bound = _bound_names(stmt)
            if bound and (_load_names(stmt) & (tainted_all | set(final_vars) | set(joined_vars))):
                tainted_all |= bound
            invalidate(bound)
    return False


def _is_relative_to_raise(stmt: ast.stmt, ctx: "_Ctx") -> bool:
    """`p.relative_to(base)` as a statement or assignment to an unrelated name:
    Path.relative_to raises ValueError when `p` leaves `base`."""
    if ctx.cwe != "CWE-22" or not isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)):
        return False
    targets = stmt.targets if isinstance(stmt, ast.Assign) else []
    targets = [stmt.target] if isinstance(stmt, ast.AnnAssign) else targets
    if any(isinstance(n, ast.Name) and n.id in ctx.names for t in targets for n in ast.walk(t)):
        return False
    call = stmt.value
    if not (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "relative_to"
        and len(call.args) >= 1
        and not call.keywords
    ):
        return False
    subject = call.func.value
    if not (_is_collapsed(subject, ctx) and _same_value(subject, ctx)):
        return False
    if all(_is_bare_root_py(arg, ctx.consts) for arg in call.args):
        return False
    return not any(
        isinstance(n, ast.Name) and n.id in ctx.names for arg in call.args for n in ast.walk(arg)
    )


_DICT_READ_METHODS = frozenset({"items", "keys", "values", "get", "copy"})
_SET_READ_METHODS = frozenset(
    {
        "intersection",
        "union",
        "difference",
        "symmetric_difference",
        "issubset",
        "issuperset",
        "isdisjoint",
    }
)
_KEY_STR_METHODS = frozenset({"upper", "lower", "strip", "lstrip", "rstrip"})


def _tail_name(expr: ast.AST | None) -> str:
    if expr is None:
        return ""
    if isinstance(expr, ast.Call):
        expr = expr.func
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return getattr(expr, "id", "")


_PRIVILEGE_FIELD_RE = re.compile(
    r"^(?:is_)?(?:admin|superuser|super_user|staff|role|roles|permissions?|privileges?)$",
    re.IGNORECASE,
)


def _is_fixed_key_dict_unpack(func: ast.AST, var: str, sink_line: int) -> bool:
    """True when a CWE-915 sink unpacks `var` as `**var` (or `defaults=var` in
    `update_or_create`) and every assignment to `var` before `sink_line` builds
    a dict with only literal non-privilege string keys, with no spread, dynamic
    key, alias, or mutating/escaping call."""
    is_unpack_sink = False
    for node in ast.walk(func):
        if not isinstance(node, ast.Call):
            continue
        if not (node.lineno <= sink_line <= (node.end_lineno or node.lineno)):
            continue
        for kw in node.keywords:
            if (
                kw.arg is None
                and isinstance(kw.value, ast.Name)
                and kw.value.id == var
                and kw.value.lineno <= sink_line <= (kw.value.end_lineno or kw.value.lineno)
            ) or (
                kw.arg == "defaults"
                and isinstance(kw.value, ast.Name)
                and kw.value.id == var
                and _tail_name(node.func) == "update_or_create"
                and kw.value.lineno <= sink_line <= (kw.value.end_lineno or kw.value.lineno)
            ):
                is_unpack_sink = True
    if not is_unpack_sink:
        return False

    def _safe_key(key: ast.expr | None) -> bool:
        return (
            isinstance(key, ast.Constant)
            and isinstance(key.value, str)
            and not _PRIVILEGE_FIELD_RE.match(key.value)
        )

    def _safe_dict(expr: ast.expr | None) -> bool:
        return isinstance(expr, ast.Dict) and all(_safe_key(k) for k in expr.keys)

    def _iter_body_nodes(stmts: list[ast.stmt]):
        for s in stmts:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            yield s
            for field_name in ("body", "orelse", "finalbody"):
                sub = getattr(s, field_name, None)
                if isinstance(sub, list) and sub and isinstance(sub[0], ast.stmt):
                    yield from _iter_body_nodes(sub)
            for handler in getattr(s, "handlers", ()) or ():
                yield from _iter_body_nodes(handler.body)
            for case in getattr(s, "cases", ()) or ():
                yield from _iter_body_nodes(case.body)

    # Reject if var is global/nonlocal anywhere in func
    body_stmts = list(_iter_body_nodes(getattr(func, "body", [])))
    for s in body_stmts:
        if isinstance(s, (ast.Global, ast.Nonlocal)) and var in s.names:
            return False

    # Require a dominating top-level dict literal assignment before sink_line
    # (and after any parameter binding)
    has_dominating_dict = False
    for s in getattr(func, "body", []):
        if s.lineno >= sink_line:
            break
        if (
            isinstance(s, ast.Assign)
            and len(s.targets) == 1
            and isinstance(s.targets[0], ast.Name)
            and s.targets[0].id == var
            and _safe_dict(s.value)
        ) or (
            isinstance(s, ast.AnnAssign)
            and isinstance(s.target, ast.Name)
            and s.target.id == var
            and _safe_dict(s.value)
        ):
            has_dominating_dict = True
    if not has_dominating_dict:
        return False

    # Validate every statement touching `var` before sink_line
    safe_targets: set[int] = set()
    for s in body_stmts:
        if s.lineno >= sink_line:
            continue
        if isinstance(s, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == var for t in s.targets):
                if len(s.targets) != 1 or not _safe_dict(s.value):
                    return False
                safe_targets.add(id(s.targets[0]))
            elif any(
                isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id == var
                for t in s.targets
            ):
                if len(s.targets) != 1 or not _safe_key(s.targets[0].slice):
                    return False
                safe_targets.add(id(s.targets[0].value))
        elif isinstance(s, ast.AnnAssign):
            t = s.target
            if isinstance(t, ast.Name) and t.id == var:
                if s.value is not None and not _safe_dict(s.value):
                    return False
                safe_targets.add(id(t))
            elif (
                isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id == var
            ):
                if not _safe_key(t.slice):
                    return False
                safe_targets.add(id(t.value))
        elif isinstance(s, ast.AugAssign):
            if isinstance(s.target, ast.Name) and s.target.id == var:
                return False
            if (
                isinstance(s.target, ast.Subscript)
                and isinstance(s.target.value, ast.Name)
                and s.target.value.id == var
                and not _safe_key(s.target.slice)
            ):
                return False
        elif isinstance(s, ast.Delete):
            for t in s.targets:
                if isinstance(t, ast.Name) and t.id == var:
                    return False

    # Reject escaping uses, aliases, or mutating method calls on `var` before sink_line
    parents: dict[int, ast.AST] = {}
    for s in body_stmts:
        if s.lineno >= sink_line:
            continue
        stack: list[ast.AST] = [s]
        while stack:
            cur = stack.pop()
            for child in ast.iter_child_nodes(cur):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                parents[id(child)] = cur
                stack.append(child)
    for node_id, parent in parents.items():
        if not isinstance(parent, ast.AST):
            continue
        for child in ast.iter_child_nodes(parent):
            if id(child) != node_id:
                continue
            if not isinstance(child, ast.Name) or child.id != var:
                continue
            if getattr(child, "lineno", sink_line) >= sink_line:
                continue
            if id(child) in safe_targets:
                continue
            if (
                isinstance(parent, ast.Subscript)
                and parent.value is child
                and isinstance(parent.ctx, ast.Load)
            ):
                continue
            if (
                isinstance(parent, ast.Attribute)
                and parent.value is child
                and parent.attr in ("get", "items", "keys", "values")
            ):
                continue
            if isinstance(parent, ast.keyword) and parent.arg is None and parent.value is child:
                continue
            return False
    return True


def _is_schema_unpack(
    repo: "Repo", tree: ast.Module, func: ast.AST, rel: str, var: str, sink_line: int
) -> bool:
    """True when a CWE-915 `Cls(**data)` sink unpacks `var` into a repo-defined
    non-ORM schema class (BaseModel, TypedDict, Schema, or @dataclass without ORM
    columns, ORM bases, SQLModel `table=True`, or `extra="allow"`)."""
    schema_bases = {"BaseModel", "TypedDict", "Schema"}
    orm_bases = {"Base", "DeclarativeBase", "Model", "Document"}
    orm_calls = {"Column", "mapped_column"}

    def allows_extra(cls_node: ast.ClassDef) -> bool:
        for stmt in cls_node.body:
            if (
                isinstance(stmt, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "model_config" for t in stmt.targets)
                and isinstance(stmt.value, ast.Call)
            ):
                for kw in stmt.value.keywords:
                    if kw.arg == "extra":
                        if isinstance(kw.value, ast.Constant) and kw.value.value == "allow":
                            return True
                        if _tail_name(kw.value) == "allow":
                            return True
            elif isinstance(stmt, ast.ClassDef) and stmt.name == "Config":
                for inner in stmt.body:
                    if isinstance(inner, ast.Assign) and any(
                        isinstance(t, ast.Name) and t.id == "extra" for t in inner.targets
                    ):
                        if isinstance(inner.value, ast.Constant) and inner.value.value == "allow":
                            return True
                        if _tail_name(inner.value) == "allow":
                            return True
        return False

    def is_non_orm_schema(cls_node: ast.ClassDef) -> bool:
        if any(
            kw.arg == "table" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in cls_node.keywords
        ):
            return False
        if allows_extra(cls_node):
            return False
        base_names = {_tail_name(b) for b in cls_node.bases}
        if base_names & orm_bases:
            return False
        has_dataclass = any(_tail_name(d) == "dataclass" for d in cls_node.decorator_list)
        if not (base_names & schema_bases or has_dataclass):
            return False
        for stmt in cls_node.body:
            if isinstance(stmt, ast.AnnAssign):
                ann = stmt.annotation
                head = ann.value if isinstance(ann, ast.Subscript) else ann
                if _tail_name(head) == "Mapped":
                    return False
            value = stmt.value if isinstance(stmt, (ast.Assign, ast.AnnAssign)) else None
            if isinstance(value, ast.Call):
                cname = _tail_name(value.func)
                recv = (
                    value.func.value.id
                    if isinstance(value.func, ast.Attribute)
                    and isinstance(value.func.value, ast.Name)
                    else ""
                )
                if cname in orm_calls or (
                    recv == "models" and (cname.endswith("Field") or cname == "ForeignKey")
                ):
                    return False
        return True

    def find_class(call_func: ast.AST) -> ast.ClassDef | None:
        if isinstance(call_func, ast.Name):
            name = call_func.id
            for node in tree.body:
                if isinstance(node, ast.ClassDef) and node.name == name:
                    return node
            for node in tree.body:
                if isinstance(node, ast.ImportFrom):
                    for a in node.names:
                        if (a.asname or a.name) == name:
                            home = repo._module_file(rel, node.module or "", node.level)
                            other = repo.tree(home) if home else None
                            if other is None:
                                continue
                            for item in other.body:
                                if isinstance(item, ast.ClassDef) and item.name == a.name:
                                    return item
        elif isinstance(call_func, ast.Attribute) and isinstance(call_func.value, ast.Name):
            alias_name = call_func.value.id
            cls_name = call_func.attr
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for a in node.names:
                        if (a.asname or a.name.split(".")[0]) == alias_name:
                            mod_name = a.name if a.asname else a.name.split(".")[0]
                            home = repo._module_file(rel, mod_name, 0)
                            other = repo.tree(home) if home else None
                            if other is None:
                                continue
                            for item in other.body:
                                if isinstance(item, ast.ClassDef) and item.name == cls_name:
                                    return item
        return None

    matched_calls = []
    for node in ast.walk(func):
        if not isinstance(node, ast.Call):
            continue
        if not (node.lineno <= sink_line <= (node.end_lineno or node.lineno)):
            continue
        for kw in node.keywords:
            if kw.arg is not None:
                continue
            v_end = kw.value.end_lineno or kw.value.lineno
            if not (kw.value.lineno <= sink_line <= v_end):
                continue
            if any(isinstance(n, ast.Name) and n.id == var for n in ast.walk(kw.value)):
                matched_calls.append(node)
                break
    if not matched_calls:
        return False
    return all(
        (cls_node := find_class(call.func)) is not None and is_non_orm_schema(cls_node)
        for call in matched_calls
    )


def _allowlisted_keys(
    repo: Repo,
    tree: ast.Module,
    file: str,
    func: ast.AST,
    var: str,
    snippet: str,
    sink_line: int,
    colls: frozenset[str],
) -> int:
    """Line of a dominating dict comprehension `{k: v for ... if k in ALLOWED}`
    in `func` or an enclosing function scope that fixes every key of `var` for
    CWE-15, or 0."""
    scopes = _enclosing_functions(tree, sink_line) or [func]
    allowed_dicts: dict[str, int] = {}
    shadowed: set[str] = set()
    scope_all_bindings = [_local_bindings(s) for s in scopes]
    for idx, scope in enumerate(scopes):
        cutoff = sink_line if idx == 0 else scopes[idx - 1].lineno
        enclosing_bindings = frozenset().union(*scope_all_bindings[idx:])
        found, dominating = _dominating(scope.body, cutoff)
        if not found:
            shadowed |= scope_all_bindings[idx]
            continue
        for stmt in dominating:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target, val = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                target, val = stmt.target, stmt.value
            else:
                continue
            if isinstance(target, ast.Name) and isinstance(val, ast.DictComp):
                name = target.id
                if name in allowed_dicts or name in shadowed:
                    continue
                if _stores(scope, name) != 1:
                    continue
                allowed_keys = _dictcomp_allowlisted_keys(
                    val, repo, file, colls, enclosing_bindings
                )
                if allowed_keys is not None and _dict_not_mutated(
                    scope,
                    name,
                    target,
                    repo,
                    file,
                    colls,
                    enclosing_bindings,
                    allowed_keys=allowed_keys,
                ):
                    allowed_dicts[name] = stmt.lineno
        shadowed |= scope_all_bindings[idx]
    if not allowed_dicts:
        return 0
    if var in allowed_dicts and snippet.strip() == var:
        return allowed_dicts[var]
    for loop in _enclosing(func.body, sink_line, ast.For):
        key, dict_name = _for_dict_key(loop, allowed_dicts)
        if not key or _reassigned(func, key, loop.lineno, sink_line):
            continue
        try:
            snk_expr = ast.parse(snippet.strip(), mode="eval").body
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        if var == key and _key_derived_expr(snk_expr, key):
            return allowed_dicts[dict_name]
        value = _assigned_once(func, var, sink_line)
        if (
            value is not None
            and value.lineno > loop.lineno
            and _key_derived_expr(value, key)
            and _key_derived_expr(snk_expr, var)
        ):
            return allowed_dicts[dict_name]
    return 0


def _const_coll_keys(
    repo: Repo, file: str, name: str, seen: set[str] | None = None
) -> frozenset[str] | None:
    """Static string keys of a verified constant collection `name` in `file`, or None."""
    seen = seen if seen is not None else set()
    if file in seen:
        return None
    seen.add(file)
    tree = repo.tree(file)
    if tree is None:
        return None
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, val = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target, val = stmt.target, stmt.value
        elif isinstance(stmt, ast.ImportFrom) and (stmt.module or stmt.level):
            for alias in stmt.names:
                if alias.name != "*" and (alias.asname or alias.name) == name:
                    home = repo._module_file(file, stmt.module or "", stmt.level)
                    return _const_coll_keys(repo, home, alias.name, seen) if home else None
            continue
        else:
            continue
        if isinstance(target, ast.Name) and target.id == name:
            while (
                isinstance(val, ast.Call)
                and isinstance(val.func, ast.Name)
                and val.func.id in _COLL_CALLS
                and len(val.args) == 1
                and not val.keywords
            ):
                val = val.args[0]
            if isinstance(val, ast.Dict):
                elts = val.keys
            elif isinstance(val, (ast.List, ast.Tuple, ast.Set)):
                elts = val.elts
            else:
                return None
            if all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in elts):
                return frozenset(e.value for e in elts)
            return None
    return None


def _dictcomp_allowlisted_keys(
    comp: ast.DictComp,
    repo: Repo,
    file: str,
    colls: frozenset[str],
    local: frozenset[str],
) -> frozenset[str] | None:
    """Static allowlisted key set of `comp`, or None when `comp` is not allowlisted."""
    if not isinstance(comp.key, ast.Name):
        return None
    dk = comp.key.id
    if any(
        isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name) and n.target.id == dk
        for n in ast.walk(comp)
    ):
        return None
    checked_at = -1
    keys: frozenset[str] | None = None
    for idx, gen in enumerate(comp.generators):
        target_names = {n.id for n in ast.walk(gen.target) if isinstance(n, ast.Name)}
        if dk in target_names and checked_at >= 0:
            return None  # later generator rebinds dk
        if checked_at >= 0 or dk not in target_names:
            continue
        for test in gen.ifs:
            conjuncts = (
                test.values
                if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And)
                else [test]
            )
            for cond in conjuncts:
                if not (
                    isinstance(cond, ast.Compare)
                    and len(cond.ops) == 1
                    and isinstance(cond.ops[0], ast.In)
                    and isinstance(cond.left, ast.Name)
                    and cond.left.id == dk
                ):
                    continue
                coll = cond.comparators[0]
                cond_keys: frozenset[str] | None = None
                if isinstance(coll, (ast.List, ast.Tuple, ast.Set)) and all(
                    isinstance(e, ast.Constant) for e in coll.elts
                ):
                    cond_keys = frozenset(e.value for e in coll.elts if isinstance(e.value, str))
                elif isinstance(coll, ast.Name) and coll.id in colls and coll.id not in local:
                    cond_keys = _const_coll_keys(repo, file, coll.id) or frozenset()
                else:
                    continue
                checked_at = idx
                keys = cond_keys if keys is None else (keys & cond_keys)
    return keys if checked_at >= 0 else None


def _walk_with_bindings(root: ast.AST, base: frozenset[str]):
    """Yield (node, active_bindings) including nested scopes' own bindings."""
    stack: list[tuple[ast.AST, frozenset[str]]] = [(root, base)]
    while stack:
        node, active = stack.pop()
        yield node, active
        if isinstance(node, ast.ExceptHandler):
            child_active = active | ({node.name} if node.name else set())
        elif isinstance(node, ast.Lambda):
            a = node.args
            params = {
                p.arg
                for p in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg]
                if p is not None
            }
            child_active = active | params
        elif node is not root and isinstance(node, _FUNCS):
            child_active = active | _local_bindings(node)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            comp_names = {
                n.id for g in node.generators for n in ast.walk(g.target) if isinstance(n, ast.Name)
            }
            child_active = active | comp_names
        else:
            child_active = active
        for child in ast.iter_child_nodes(node):
            stack.append((child, child_active))


def _dict_not_mutated(
    func: ast.AST,
    name: str,
    definition: ast.Name | None,
    repo: Repo,
    file: str,
    colls: frozenset[str],
    local: frozenset[str],
    follow_helpers: bool = True,
    allowed_keys: frozenset[str] = frozenset(),
) -> bool:
    parents = {id(child): node for node in ast.walk(func) for child in ast.iter_child_nodes(node)}
    for node, active in _walk_with_bindings(func, local):
        if node is definition or not (isinstance(node, ast.Name) and node.id == name):
            continue
        if not isinstance(node.ctx, ast.Load):
            return False
        parent = parents.get(id(node))
        if isinstance(parent, ast.Attribute) and parent.value is node:
            call = parents.get(id(parent))
            if (
                parent.attr in _DICT_READ_METHODS
                and isinstance(call, ast.Call)
                and call.func is parent
            ):
                continue
            return False
        if isinstance(parent, ast.For) and parent.iter is node:
            continue
        if isinstance(parent, ast.Subscript) and parent.value is node:
            if isinstance(parent.ctx, ast.Load) or (
                isinstance(parent.ctx, ast.Store)
                and isinstance(parent.slice, ast.Constant)
                and isinstance(parent.slice.value, str)
                and parent.slice.value in allowed_keys
            ):
                continue
            return False
        if isinstance(parent, (ast.If, ast.Compare, ast.UnaryOp)):
            continue
        if isinstance(parent, ast.keyword) and parent.arg is None and parent.value is node:
            continue  # `**safe` unpacking reads the allowlisted dict without mutating it
        if isinstance(parent, ast.Call) and node in parent.args:
            fn = parent.func
            if isinstance(fn, ast.Name) and fn.id in _READ_CALLS and fn.id not in active:
                continue
            if (
                isinstance(fn, ast.Attribute)
                and fn.attr in ("update", "from_mapping")
                and isinstance(fn.value, ast.Attribute)
                and fn.value.attr in ("environ", "config")
            ):
                continue
            if (
                isinstance(fn, ast.Attribute)
                and fn.attr in _SET_READ_METHODS
                and not parent.keywords
                and isinstance(fn.value, ast.Name)
                and fn.value.id in colls
                and fn.value.id not in active
            ):
                continue
            if (
                follow_helpers
                and isinstance(fn, ast.Name)
                and fn.id not in active
                and not any(isinstance(a, ast.Starred) for a in parent.args)
                and not any(k.arg is None for k in parent.keywords)
                and not any(k.value is node for k in parent.keywords)
            ):
                found = repo._find_def(file, fn.id)
                if found is None:
                    return False
                home, helper_func = found
                home_tree = repo.tree(home)
                if home_tree is None or not _plain(helper_func, home_tree):
                    return False
                params = [*helper_func.args.posonlyargs, *helper_func.args.args]
                indices = [i for i, a in enumerate(parent.args) if a is node]
                if not indices or any(i >= len(params) for i in indices):
                    return False
                home_colls = repo.constant_colls(home)
                home_locals = _local_bindings(helper_func)
                if all(
                    _stores(helper_func, params[i].arg) == 0
                    and _dict_not_mutated(
                        helper_func,
                        params[i].arg,
                        None,
                        repo,
                        home,
                        home_colls,
                        home_locals,
                        follow_helpers=False,
                        allowed_keys=allowed_keys,
                    )
                    for i in indices
                ):
                    continue
            return False
        return False
    return True


def _enclosing(block: list[ast.stmt], sink_line: int, kind: type) -> list:
    """The enclosing `kind` statements whose body holds `sink_line`, outermost
    first, on the sink's own path (the way _dominating walks)."""
    for stmt in block:
        if not stmt.lineno <= sink_line <= stmt.end_lineno:
            continue
        subs: list[list[ast.stmt]] = []
        if isinstance(stmt, ast.If):
            subs = [stmt.body, stmt.orelse]
        elif isinstance(stmt, (*_LOOPS, ast.With, ast.AsyncWith)):
            subs = [stmt.body, getattr(stmt, "orelse", [])]
        elif isinstance(stmt, ast.Try):
            subs = [stmt.body, *(h.body for h in stmt.handlers), stmt.orelse, stmt.finalbody]
        if isinstance(stmt, kind):
            if stmt.body and stmt.body[0].lineno <= sink_line <= stmt.body[-1].end_lineno:
                return [stmt, *_enclosing(stmt.body, sink_line, kind)]
            return _enclosing(getattr(stmt, "orelse", []), sink_line, kind)
        for sub in subs:
            if sub and sub[0].lineno <= sink_line <= sub[-1].end_lineno:
                return _enclosing(sub, sink_line, kind)
        return []
    return []


def _for_dict_key(loop: ast.For, allowed_dicts: dict[str, int]) -> tuple[str | None, str]:
    it = loop.iter
    if isinstance(it, ast.Name) and it.id in allowed_dicts and isinstance(loop.target, ast.Name):
        return loop.target.id, it.id
    if (
        isinstance(it, ast.Call)
        and isinstance(it.func, ast.Attribute)
        and isinstance(it.func.value, ast.Name)
        and it.func.value.id in allowed_dicts
        and not it.args
        and not it.keywords
    ):
        dname = it.func.value.id
        if it.func.attr == "keys" and isinstance(loop.target, ast.Name):
            return loop.target.id, dname
        if (
            it.func.attr == "items"
            and isinstance(loop.target, (ast.Tuple, ast.List))
            and len(loop.target.elts) == 2
            and isinstance(loop.target.elts[0], ast.Name)
        ):
            return loop.target.elts[0].id, dname
    return None, ""


def _key_derived_expr(expr: ast.expr, key: str) -> bool:
    """True when `expr` is built purely from `key`, constants, f-strings, +/%,
    and pure case/trim/replace string methods, with no other local name."""
    if isinstance(expr, ast.Constant):
        return isinstance(expr.value, (str, int, float))
    if isinstance(expr, ast.Name):
        return expr.id == key
    if isinstance(expr, ast.JoinedStr):
        return all(_key_derived_expr(v, key) for v in expr.values)
    if isinstance(expr, ast.FormattedValue):
        return _key_derived_expr(expr.value, key)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return _key_derived_expr(expr.left, key) and _key_derived_expr(expr.right, key)
    if isinstance(expr, ast.Tuple):
        return all(_key_derived_expr(e, key) for e in expr.elts)
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and not expr.keywords:
        if expr.func.attr in _KEY_STR_METHODS and not expr.args:
            return _key_derived_expr(expr.func.value, key)
        if (
            expr.func.attr == "replace"
            and len(expr.args) in (2, 3)
            and all(isinstance(a, ast.Constant) for a in expr.args)
        ):
            return _key_derived_expr(expr.func.value, key)
    return False


def _looked_up(func: ast.AST, var: str, snippet: str, sink_line: int, maps: frozenset[str]) -> int:
    """The line where the value at the sink became one the code fixed: `var` is
    assigned once, on the sink's path, from a lookup in a constant map of
    constants (`module = MODULES[name]`), or the sink reads `var` only as the key
    of such a lookup (`__import__(MODULES[name])`). 0 when neither holds."""
    if not maps:
        return 0
    value = _assigned_once(func, var, sink_line)
    if value is not None and _fixed_lookup(value, func, maps, sink_line) is not None:
        return value.lineno
    try:
        expr = ast.parse(snippet.strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return 0
    keyed = set()
    for node in ast.walk(expr):
        key = _fixed_lookup(node, func, maps, sink_line)
        if key is not None:
            keyed |= {id(n) for n in ast.walk(key)}
    uses = [n for n in ast.walk(expr) if isinstance(n, ast.Name) and n.id == var]
    return sink_line if uses and all(id(n) in keyed for n in uses) else 0


def _fixed_lookup(
    expr: ast.AST, func: ast.AST, maps: frozenset[str], sink_line: int
) -> ast.expr | None:
    """The key of `expr` when it is a lookup in a constant map of constants:
    MAP[key], MAP.get(key) or MAP.get(key, CONSTANT). A default that is not a
    constant may hand the key straight back, so it is no lookup."""
    if isinstance(expr, ast.Subscript) and isinstance(expr.ctx, ast.Load):
        mapping, key = expr.value, expr.slice
    elif (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "get"
        and not expr.keywords
        and len(expr.args) in (1, 2)
        and all(isinstance(a, ast.Constant) for a in expr.args[1:])
    ):
        mapping, key = expr.func.value, expr.args[0]
    else:
        return None
    return key if _fixed_map(mapping, func, maps, sink_line) else None


def _fixed_map(
    expr: ast.expr, func: ast.AST, maps: frozenset[str], sink_line: int, depth: int = 0
) -> bool:
    """`expr` is a constant map of constants: its module name, a local name
    assigned once from one, or a conditional between two of them."""
    if depth > 3:
        return False
    if isinstance(expr, ast.IfExp):
        return all(
            _fixed_map(e, func, maps, sink_line, depth + 1) for e in (expr.body, expr.orelse)
        )
    if not isinstance(expr, ast.Name):
        return False
    if expr.id not in _locals(func):
        return expr.id in maps
    value = _assigned_once(func, expr.id, sink_line)
    return value is not None and _fixed_map(value, func, maps, sink_line, depth + 1)


def _assigned_once(func: ast.AST, var: str, sink_line: int) -> ast.expr | None:
    """The value `var` holds at the sink when the function stores it once, in a
    plain assignment on the sink's path, and it is not a parameter."""
    args = func.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]
    if var in {a.arg for a in params if a is not None} or _stores(func, var) != 1:
        return None
    for stmt in _dominating(func.body, sink_line)[1]:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == var
        ):
            return stmt.value
    return None


def _decoded(snippet: str, var: str) -> bool:
    """`var` sits inside a call in the sink expression other than a path join or
    normalization, which may decode or rewrite it."""
    try:
        expr = ast.parse(snippet.strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return True
    return any(
        isinstance(c, ast.Call)
        and _join_base(c) is None
        and _call_name(c) not in _NORMALIZERS
        and any(isinstance(n, ast.Name) and n.id == var for n in ast.walk(c))
        for c in ast.walk(expr)
    )


def _is_copy(func: ast.AST, var: str, sink_line: int) -> bool:
    """`var` is assigned once on the sink's path from another bare name (`y = x`),
    not built from a larger expression."""
    for stmt in _dominating(func.body, sink_line)[1]:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == var
        ):
            return isinstance(stmt.value, ast.Name)
    return False


def _origins(func: ast.AST, var: str, sink_line: int, depth: int = 0) -> set[str]:
    """The local names `var` is built from: `var` is stored once, on the sink's
    path, from an expression without a call on a local name, whose local names
    (self or cls as the receiver of an attribute such as self._dir aside) are not
    stored again before the sink. A name built
    the same way counts as the names it is built from, up to three deep. Empty
    when `var` is not built so."""
    local = _locals(func)
    for stmt in _dominating(func.body, sink_line)[1]:
        if not (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and stmt.targets[0].id == var
            and _stores(func, var) == 1
        ):
            continue
        # A call may decode or rewrite what it is handed (`BASE / unquote(fid)`),
        # so a local name inside one leaves the value not built from it.
        if any(
            isinstance(n, ast.Name) and n.id in local
            for c in ast.walk(stmt.value)
            if isinstance(c, ast.Call)
            for n in ast.walk(c)
        ):
            return set()
        names = {
            n.id
            for n in ast.walk(stmt.value)
            if isinstance(n, ast.Name)
            and n.id in local
            and not (
                n.id in ("self", "cls")
                and any(isinstance(a, ast.Attribute) and a.value is n for a in ast.walk(stmt.value))
            )
        }
        out = set()
        for name in names:
            if name == var or _reassigned(func, name, stmt.end_lineno, sink_line):
                return set()
            inner = _origins(func, name, sink_line, depth + 1) if depth < 2 else set()
            out |= inner or {name}
        return out
    return set()


def _ctx_before(
    repo: "Repo | None",
    func: ast.AST,
    dominating: list,
    var: str,
    sink_line: int,
    cwe: str,
    consts: dict[str, str],
    colls: frozenset[str],
    file: str,
    local: frozenset[str],
    joins: frozenset[str],
    direct: bool,
    tainted: frozenset[str],
    line: int,
) -> "_Ctx":
    """What a check at `line` of `func`, before the sink at `sink_line`, is judged
    against: the names standing for `var` there, and the facts known about them."""
    before = [s for s in dominating if s.end_lineno < line]
    names = {var} | _aliases(func, before, var, sink_line)
    # Inside a helper (repo None) a name assigned from realpath(var) and the like
    # stands for var; at a sink only one assigned from the join the sink reads.
    derived = _derived(func, before, names, sink_line, joins, joins_only=repo is not None)
    names |= derived
    jnames = frozenset(derived) if repo is not None else frozenset()
    collapsed, bases, absolute = None, frozenset(), frozenset()
    if cwe == "CWE-22":
        collapsed = _guaranteed_names(func, before, names, _COLLAPSERS, sink_line)
        bases = frozenset(_absolute_names(func, before, names | tainted, sink_line, consts))
        absolute = frozenset(_guaranteed_names(func, before, names, _ABSOLUTE, sink_line))
        tainted = _transitive_tainted(before, tainted | names)
        prefixes = _base_prefix_names(func, before, bases, names | tainted, consts, sink_line)
    elif cwe == "CWE-601":
        tainted = _transitive_tainted(before, tainted | names)
        prefixes = frozenset()
    else:
        prefixes = frozenset()
    url_path_only = cwe == "CWE-918" and _in_url_path_after_base(func, sink_line, names)
    return _Ctx(
        names,
        collapsed,
        cwe,
        consts,
        repo,
        file,
        colls,
        local,
        joins,
        direct,
        jnames,
        bases,
        absolute,
        tainted,
        prefixes,
        url_path_only,
    )


_SAFE_REDIRECT_FUNCS = frozenset(
    {
        "url_for",
        "flask.url_for",
        "reverse",
        "django.urls.reverse",
        "reverse_lazy",
        "django.urls.reverse_lazy",
    }
)


def _safe_fallback(stmt: ast.If, var: str, ctx: "_Ctx") -> bool:
    """True when an `if` with no `else` overwrites `var` on its last statement
    with a constant literal, a module constant, or (for CWE-601) an untainted
    internal route lookup (`url_for`/`reverse`)."""
    if stmt.orelse or not stmt.body:
        return False
    pair = _single_assign(stmt.body[-1])
    if pair is None or pair[0].id != var:
        return False
    rhs = pair[1]
    if isinstance(rhs, ast.Constant):
        return True
    if isinstance(rhs, ast.Name) and rhs.id in ctx.consts:
        return True
    if ctx.cwe == "CWE-601" and isinstance(rhs, ast.Call):
        dotted = _dotted(rhs.func)
        root_name = dotted.split(".", 1)[0] if dotted else None
        if root_name and root_name in ctx.local:
            return False
        if dotted in _SAFE_REDIRECT_FUNCS or (
            isinstance(rhs.func, ast.Attribute)
            and rhs.func.attr == "url_for"
            and isinstance(rhs.func.value, ast.Name)
            and rhs.func.value.id in ("flask", "request")
        ):
            return not (_load_names(rhs) & ctx.tainted)
    return False


def _guard(
    repo: Repo | None,
    func: ast.AST,
    var: str,
    sink_line: int,
    cwe: str,
    consts: dict[str, str],
    colls: frozenset[str],
    file: str,
    value: ast.expr | None = None,
    joins: frozenset[str] = frozenset(),
    direct: bool = True,
    tainted: frozenset[str] = frozenset(),
) -> tuple[str | None, int]:
    """The guard on `var` that protects line `sink_line` of `func`: (kind or
    "candidate", guard line), or (None, 0). With `repo` None the function is a
    helper being checked for Repo.predicate: no further helper is followed, and a
    name assigned once from realpath, Path(...) and the like of the checked
    value counts as it (`real = os.path.realpath(p)`), as in Repo._checks.
    `value`, a returned expression, may be the check itself. `joins` are the bases
    of the os.path.join(BASE, var) the sink reads (_sink_joins): a check on that
    join, or on a name assigned from it, guards it too."""
    found, dominating = _dominating(func.body, sink_line)
    if not found:
        return None, 0
    candidate = None
    local = frozenset() if repo is None else _local_bindings(func)

    ctx_before = functools.partial(
        _ctx_before,
        repo,
        func,
        dominating,
        var,
        sink_line,
        cwe,
        consts,
        colls,
        file,
        local,
        joins,
        direct,
        tainted,
    )

    if value is not None:
        kind = _classify(ast.UnaryOp(op=ast.Not(), operand=value), ctx_before(sink_line))
        if kind:
            return kind, sink_line
    for stmt in dominating:
        held = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
        call = held.value if isinstance(held, ast.Await) else held
        if isinstance(call, ast.Call):
            callee = call.func
            if repo is None or (isinstance(callee, ast.Name) and callee.id in local):
                continue
            ctx = ctx_before(stmt.lineno)
            if cwe == "CWE-22" and (pair := _single_assign(stmt)) is not None:
                if pair[0].id == var and not _reassigned(func, var, stmt.end_lineno, sink_line):
                    bare_roots = _local_bare_roots(
                        [s for s in dominating if s.end_lineno < stmt.lineno], consts
                    )
                    if repo.cleaner_call(
                        call, isinstance(held, ast.Await), file, stmt.lineno, ctx, bare_roots
                    ):
                        return "separator", stmt.lineno
            if repo.checking_call(stmt, file, ctx, 0) and not _reassigned(
                func, var, stmt.end_lineno, sink_line
            ):
                return "helper", stmt.lineno
            continue
        if not isinstance(stmt, ast.If):
            continue
        exits = _exits(stmt.body)
        ctx = ctx_before(stmt.lineno)
        fallback = not exits and _safe_fallback(stmt, var, ctx)
        if not exits and not fallback:
            continue
        kind = _classify(stmt.test, ctx)
        # From the end of the exiting branch (or end of the fallback if), so a store
        # in the else branch counts.
        after = stmt.body[-1].end_lineno if exits else stmt.end_lineno
        if kind and not _stores(stmt.test, var) and not _reassigned(func, var, after, sink_line):
            return kind, stmt.lineno
        if exits and kind is None and candidate is None and _is_predicate(stmt.test, ctx.names):
            candidate = stmt.lineno
    # The sink inside the branch a check selects: `if is_inside(p, BASE): open(p)`.
    for stmt in _enclosing_ifs(func.body, sink_line):
        ctx = ctx_before(stmt.lineno)
        conjuncts = stmt.test.values if isinstance(stmt.test, ast.BoolOp) else [stmt.test]
        if isinstance(stmt.test, ast.BoolOp) and not isinstance(stmt.test.op, ast.And):
            continue
        # The whole test first: a relative-path check needs both of its parts.
        for test in [stmt.test, *conjuncts] if len(conjuncts) > 1 else conjuncts:
            kind = _classify(ast.UnaryOp(op=ast.Not(), operand=test), ctx)
            if kind and not _reassigned(func, var, stmt.lineno - 1, sink_line):
                return kind, stmt.lineno
    return ("candidate", candidate) if candidate else (None, 0)


def _enclosing_ifs(block: list[ast.stmt], sink_line: int) -> list[ast.If]:
    """The `if` statements whose true branch holds the sink, outermost first,
    on the sink's own path (the way _dominating walks)."""
    return _enclosing(block, sink_line, ast.If)


def _enclosing_functions(tree: ast.AST, line: int) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    """All functions whose span contains `line`, sorted innermost first."""
    return sorted(
        (n for n in ast.walk(tree) if isinstance(n, _FUNCS) and n.lineno <= line <= n.end_lineno),
        key=lambda n: (n.lineno, n.col_offset),
        reverse=True,
    )


def _enclosing_function(tree: ast.AST, line: int) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    """The innermost function whose span contains `line`."""
    scopes = _enclosing_functions(tree, line)
    return scopes[0] if scopes else None


def _dominating(block: list[ast.stmt], sink_line: int) -> tuple[bool, list[ast.stmt]]:
    """Return (found, statements that run before the sink on its path): the
    earlier siblings in `block`, plus, recursively, the earlier siblings in
    whichever nested block holds the sink. A branch or loop that does not hold
    the sink is never looked into; a `try` whose handlers all leave is
    (_completed)."""
    before: list[ast.stmt] = []
    for stmt in block:
        if not stmt.lineno <= sink_line <= stmt.end_lineno:
            before.extend(_completed(stmt))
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


def _flatten_try(body: list[ast.stmt], handler_ok) -> list[ast.stmt]:
    """Expand `try` blocks whose handlers all satisfy `handler_ok` and have no
    `finally` (and no early `return` in any handler when `handler_ok` is `_raises`)."""
    out: list[ast.stmt] = []
    for stmt in body:
        if (
            isinstance(stmt, ast.Try)
            and stmt.handlers
            and not stmt.finalbody
            and all(handler_ok(h.body) for h in stmt.handlers)
            and not (
                handler_ok is _raises
                and any(isinstance(n, ast.Return) for h in stmt.handlers for n in ast.walk(h))
            )
        ):
            out.extend(_flatten_try([*stmt.body, *stmt.orelse], handler_ok))
        else:
            out.append(stmt)
    return out


def _completed(stmt: ast.stmt) -> list[ast.stmt]:
    """`stmt`, or past a `try` whose handlers all leave, the statements of its
    body and else, which then ran to the end:
    `try: real = os.path.realpath(p) except OSError: raise`."""
    return _flatten_try([stmt], _exits)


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
    except (SyntaxError, ValueError, RecursionError, MemoryError):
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


def _derived(
    func: ast.AST,
    before: list[ast.stmt],
    names: set[str],
    sink_line: int,
    joins: frozenset[str] = frozenset(),
    joins_only: bool = False,
) -> set[str]:
    """Names assigned once, on the check's path, from realpath, abspath,
    normpath, Path(...) or .resolve() of one of `names`, or of an
    os.path.join(BASE, ...) with a base in `joins`, when no name the value
    reads is assigned again before the sink. With `joins_only`, only those
    that go through such a join (maybe through an earlier such name)."""
    out: set[str] = set()
    for stmt in before:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Call)
            and _is_subject(stmt.value, names | out, joins)
            and not (joins_only and _is_subject(stmt.value, names))
            and _stores(func, stmt.targets[0].id) == 1
            and not any(
                isinstance(n, ast.Name) and _reassigned(func, n.id, stmt.end_lineno, sink_line)
                for n in ast.walk(stmt.value)
            )
        ):
            out.add(stmt.targets[0].id)
    return out


def _bound_names(node: ast.AST) -> set[str]:
    """Every name bound or deleted inside `node` (stores, dels, except aliases,
    defs, classes, imports, global/nonlocal)."""
    out: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            out.add(n.id)
        elif (isinstance(n, ast.ExceptHandler) and n.name) or isinstance(
            n, (*_FUNCS, ast.ClassDef)
        ):
            out.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            out |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            out |= set(n.names)
    return out


def _local_bindings(func: ast.AST) -> frozenset[str]:
    """Every name `func` binds itself: parameters, stores, dels, except aliases,
    nonlocal/global, and the defs, classes and imports inside it. A call to one
    is not a call to the module's function of that name."""
    names = _locals(func)
    for node in ast.walk(func):
        if node is func:
            continue
        if isinstance(node, (*_FUNCS, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names |= {(a.asname or a.name).split(".")[0] for a in node.names}
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            names |= set(node.names)
    return frozenset(names)


def _transitive_tainted(before: list[ast.stmt], seeds: frozenset[str] | set[str]) -> frozenset[str]:
    """`seeds` plus names assigned on `before` from expressions mentioning them."""
    tainted = set(seeds)
    for stmt in before:
        if isinstance(stmt, ast.Assign) and _expr_names(stmt.value) & tainted:
            for t in stmt.targets:
                tainted |= _bound_names(t)
        elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)) and stmt.value:
            if _expr_names(stmt.value) & tainted:
                tainted |= _bound_names(stmt.target)
        for n in ast.walk(stmt):
            if isinstance(n, ast.NamedExpr) and _expr_names(n.value) & tainted:
                tainted |= _bound_names(n.target)
    return frozenset(tainted)


def _absolute_names(
    func: ast.AST,
    before: list[ast.stmt],
    names: set[str],
    sink_line: int,
    consts: dict[str, str] | None = None,
) -> set[str]:
    """Names assigned on the check's path from realpath, abspath or resolve() of
    something that reads none of `names`, directly or through names assigned
    earlier on the path, maybe inside str() or Path(), and not assigned again
    before the sink. A base made from the checked value or its source
    (`root = os.path.realpath(os.path.dirname(p))`) or a bare root
    (`os.path.realpath("/")`) confines nothing."""
    consts = consts or {}
    local_bare = _local_bare_roots(before, consts)
    reads: dict[str, set[str]] = {}  # name -> every name its value reads, transitively
    out = set()
    for stmt in before:
        if not (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            continue
        value = stmt.value
        read = {n.id for n in ast.walk(value) if isinstance(n, ast.Name)}
        read |= {r for n in read for r in reads.get(n, ())}
        reads[stmt.targets[0].id] = read
        if not isinstance(value, ast.Call):
            continue
        while isinstance(value, ast.Call) and _call_name(value) in ("str", "Path", "normcase"):
            if len(value.args) != 1 or value.keywords:
                break
            value = value.args[0]
        if (
            isinstance(value, ast.Call)
            and _call_name(value) in _ABSOLUTE
            and stmt.targets[0].id not in names
            and not read & names
            and not _reassigned(func, stmt.targets[0].id, stmt.end_lineno, sink_line)
        ):
            inner_args: list[ast.expr]
            if (
                _call_name(value) == "resolve"
                and isinstance(value.func, ast.Attribute)
                and not value.args
            ):
                recv = _unwrap_normcase(value.func.value)
                inner_args = list(recv.args) if isinstance(recv, ast.Call) else [recv]
            else:
                inner_args = list(value.args)
            is_root = any(
                _is_bare_root_py(_unwrap_normcase(a), consts)
                or (isinstance(a, ast.Name) and a.id in local_bare)
                for a in inner_args
            )
            if not is_root and (
                len(inner_args) == 1
                and isinstance(inner_args[0], ast.Name)
                and inner_args[0].id in consts
                and _is_bare_root_py(inner_args[0], consts)
            ):
                is_root = True
            if not is_root:
                out.add(stmt.targets[0].id)
    return out


def _base_prefix_names(
    func: ast.AST,
    before: list[ast.stmt],
    bases: frozenset[str],
    tainted: frozenset[str],
    consts: dict[str, str],
    sink_line: int,
) -> frozenset[str]:
    """Local names assigned once from `base + os.sep` or `os.path.join(base, "")`
    (optionally inside normcase) where `base` is in `bases`."""
    if not bases:
        return frozenset()
    tmp = _Ctx(set(), None, "CWE-22", consts, bases=bases, tainted=tainted)
    out: set[str] = set()
    for stmt in before:
        pair = _single_assign(stmt)
        if pair is None:
            continue
        target, value = pair
        if (
            target.id not in tainted
            and not _reassigned(func, target.id, stmt.end_lineno, sink_line)
            and _base_with_sep(value, tmp)
        ):
            out.add(target.id)
    return frozenset(out)


def _guaranteed_names(
    func: ast.AST,
    before: list[ast.stmt],
    names: set[str],
    calls: frozenset[str],
    sink_line: int,
) -> set[str]:
    """Names in `names` guaranteed to come from `calls` on the guard's path and
    not assigned again before the sink."""
    return {name for name in names if _guaranteed_calls(func, before, name, calls, sink_line)}


def _reassigned(func: ast.AST, name: str, after: int, sink_line: int) -> bool:
    """True if `name` can be stored to between line `after` and the sink: a store
    after `after` up to the sink's line, anywhere in a loop that starts after
    `after` and re-runs the sink, or anywhere at all when a `nonlocal` or `global`
    lets a closure or another function store it. On the sink's own line only the
    targets of the sink's statement are exempt (`x = fetch(x)` stores after the
    sink), and only when that line holds one statement and no loop re-runs it.
    Line-based over the whole function, so a store in an unrelated branch also
    counts; that only keeps a finding, never drops one."""
    end, looped = sink_line, False
    for node in ast.walk(func):
        if isinstance(node, _LOOPS) and after < node.lineno <= sink_line <= node.end_lineno:
            end, looped = max(end, node.end_lineno), True
        if isinstance(node, (ast.Nonlocal, ast.Global)) and name in node.names:
            return True
    exempt = set() if looped else _sink_targets(func, sink_line)
    return any(
        isinstance(n, ast.Name)
        and isinstance(n.ctx, ast.Store)
        and n.id == name
        and after < n.lineno <= end
        and id(n) not in exempt
        for n in ast.walk(func)
    )


def _sink_targets(func: ast.AST, line: int) -> set[int]:
    """The names the assignment on `line` stores, when it is the only simple
    statement on that line: they are stored after its value, the sink, runs."""
    simple = [
        s
        for s in ast.walk(func)
        if isinstance(s, ast.stmt)
        and not isinstance(s, _COMPOUND)
        and s.lineno <= line <= s.end_lineno
    ]
    if len(simple) != 1 or not isinstance(simple[0], (ast.Assign, ast.AugAssign, ast.AnnAssign)):
        return set()
    stmt = simple[0]
    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
    return {id(n) for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)}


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
    colls: frozenset[str] = frozenset()  # the module's constant collections
    local: frozenset[str] = frozenset()  # names the enclosing function binds itself
    joins: frozenset[str] = frozenset()  # bases of the join(BASE, var) the sink reads
    # Whether the sink reads var itself (maybe through realpath and the like): a
    # containment check proves where the checked value is, so it covers the sink
    # only when that is the value the sink reads (_same_value).
    direct: bool = True
    jnames: frozenset[str] = frozenset()  # names assigned from the join the sink reads
    # Names other than the tainted ones assigned once from realpath, abspath or
    # resolve(): absolute, `..`-free bases a prefix check may be made against.
    bases: frozenset[str] = frozenset()
    # Names in `names` proven to hold a realpath/abspath/resolve result.
    absolute: frozenset[str] = frozenset()
    # All names in the finding's flow within this file.
    tainted: frozenset[str] = frozenset()
    # Local names assigned once from `base + os.sep` or `os.path.join(base, "")`.
    prefixes: frozenset[str] = frozenset()
    # For CWE-918: True when every sink URL reference to `names` lies in an f-string
    # path component strictly after a base URL expression and literal "/".
    url_path_only: bool = False


def _classify(test: ast.expr, ctx: _Ctx) -> str | None:
    names = ctx.names
    if ctx.cwe == "CWE-601" and _relative_path(test, ctx):
        return "relative"
    if ctx.cwe == "CWE-22" and (_no_separators(test, ctx) or _no_climb(test, ctx)):
        return "separator"  # either way a value that cannot climb, wherever it is joined
    if ctx.cwe == "CWE-88" and _no_leading_dash(test, ctx):
        return "no-dash"
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) and len(test.values) == 2:
        # `if p != base and not p.startswith(base + os.sep): exit`: afterwards p is
        # the base itself, or passed the check against it.
        for equal, other in (test.values, test.values[::-1]):
            if (
                isinstance(equal, ast.Compare)
                and len(equal.ops) == 1
                and isinstance(equal.ops[0], ast.NotEq)
                and _same_value(equal.left, ctx)
                and isinstance(equal.comparators[0], ast.Name)
                and equal.comparators[0].id in ctx.bases
                and any(
                    isinstance(n, ast.Name) and n.id == equal.comparators[0].id
                    for n in ast.walk(other)
                )
            ):
                return _classify(other, ctx)
        return None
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
            _membership(test, negated, ctx)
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
    if ctx.cwe == "CWE-601" and _django_url_check(test, ctx):
        return "redirect-check"
    # A number or a word is still a host: http://2130706433/ is 127.0.0.1, and
    # "localhost" is alphanumeric. open(3) reads file descriptor 3, so a check
    # that the value is a number does not confine a path; a digit string does.
    if (ctx.cwe != "CWE-918" or ctx.url_path_only) and _type_shape(test, names, ctx.cwe != "CWE-22"):
        return "type"
    if _helper_predicate(test, ctx):
        return "helper"
    return None


def _helper_predicate(call: ast.Call, ctx: _Ctx) -> bool:
    """`is_path_inside(x, BASE)`, a call to a repo function that Repo.predicate
    shows returns a true value only when the parameter x binds to passed a closed
    shape. A name the calling function binds itself is not that function."""
    if ctx.repo is None or not isinstance(call.func, ast.Name) or call.func.id in ctx.local:
        return False
    for direct in (True, False):
        i = ctx.repo.predicate(ctx.file, call.func.id, ctx.cwe, direct)
        if i is not None and i < len(call.args) and _checked_arg(call.args[i], ctx, direct):
            return True
    return False


def _same_value(expr: ast.expr, ctx: _Ctx) -> bool:
    """For a containment check (a prefix, commonpath, parents, is_relative_to):
    the checked expression is the value the sink reads. realpath(x) inside BASE
    says nothing about join(BASE, x): with x = "../../etc/passwd" and a working
    directory deep inside BASE, the check passes and the join escapes. A URL
    prefix that fixes the host holds for whatever is appended, so for SSRF any
    form of the value counts."""
    if ctx.cwe != "CWE-22":
        return _is_subject(expr, ctx.names, ctx.joins)
    names = ctx.names if ctx.direct else ctx.jnames
    return _is_subject(expr, names, ctx.joins, ctx.names)


def _checked_arg(arg: ast.expr, ctx: _Ctx, direct: bool) -> bool:
    """A helper's argument, for a helper judged with `direct` (Repo.predicate):
    one that may make containment checks needs the very value the sink reads."""
    return _same_value(arg, ctx) if direct else _is_subject(arg, ctx.names, ctx.joins)


def _is_collapsed(expr: ast.expr, ctx: _Ctx) -> bool:
    """For a path finding, the value has had `..` collapsed: a name assigned from
    realpath, abspath, normpath or resolve(), or such a call itself (optionally
    wrapped in normcase)."""
    if ctx.collapsed is None:
        return True
    expr = _unwrap_normcase(expr)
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
    if _same_value(subject, ctx) and _is_collapsed(subject, ctx):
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


def _membership(test: ast.Compare, negated: bool, ctx: _Ctx) -> str | None:
    """`x not in ALLOWED` (a literal collection, or a module constant collection
    that nothing changes: Repo.constant_colls). Exiting on `x in ALLOWED` sends
    the unknown values on, so it is not a guard, and neither is `x in BLOCKED`:
    a blocklist cannot name every bad value."""
    names = ctx.names
    if not (
        len(test.ops) == 1
        and isinstance(test.ops[0], (ast.In, ast.NotIn))
        and _is_subject(test.left, names)
    ):
        return None
    coll = test.comparators[0]
    rejects_unknown = isinstance(test.ops[0], ast.NotIn) != negated
    if not rejects_unknown:
        return None
    literal = isinstance(coll, (ast.List, ast.Tuple, ast.Set)) and all(
        isinstance(e, ast.Constant) for e in coll.elts
    )
    constant = isinstance(coll, ast.Name) and coll.id in ctx.colls
    return "membership" if literal or constant else None


def _commonpath(test: ast.Compare, negated: bool, ctx: _Ctx) -> str | None:
    """`commonpath([base, x]) != base`, or `not (... == base)`. commonpath does
    not collapse `..`, so for a path x must have been collapsed. commonprefix is no
    guard: it compares characters, so "/srv/data2" passes for base "/srv/data"."""
    if not (len(test.ops) == 1 and isinstance(test.ops[0], (ast.Eq, ast.NotEq))):
        return None
    if isinstance(test.ops[0], ast.NotEq) == negated:
        return None
    for side in (test.left, test.comparators[0]):
        if (
            isinstance(side, ast.Call)
            and _call_name(side) == "commonpath"
            and any(
                _same_value(e, ctx) and _is_collapsed(e, ctx)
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
    if not (_is_collapsed(subject, ctx) and _same_value(subject, ctx)):
        return False
    if len(call.args) != 1:
        return False
    arg = call.args[0]
    choices = arg.elts if isinstance(arg, ast.Tuple) and arg.elts else [arg]
    if ctx.cwe == "CWE-22":
        return all(
            (_ends_with_sep(c, ctx.consts, ctx) and not _only_seps(c, ctx.consts))
            or _base_with_sep(c, ctx)
            for c in choices
        )
    return all(_URL_PREFIX.match(_str_value(c, ctx.consts) or "") for c in choices)


def _is_drive_only(val: str | None) -> bool:
    return bool(val and re.fullmatch(r"[A-Za-z]:", val))


def _join_empty_base(expr: ast.expr, ctx: _Ctx | None = None) -> ast.expr | None:
    """Return `base` for `os.path.join(base, "")` (posixpath, ntpath, or bare
    `join` proven imported from one and not locally shadowed), which appends a
    trailing separator in Python stdlib. Never matches `Path(base, "")` or
    `str.join`."""
    if not isinstance(expr, ast.Call):
        return None
    if len(expr.args) != 2 or expr.keywords or any(isinstance(a, ast.Starred) for a in expr.args):
        return None
    second = expr.args[1]
    if not (isinstance(second, ast.Constant) and second.value == ""):
        return None
    func = expr.func
    if isinstance(func, ast.Name):
        ok = False
        if (
            func.id == "join"
            and ctx is not None
            and "join" not in ctx.local
            and ctx.repo is not None
            and ctx.file
        ):
            tree = ctx.repo.tree(ctx.file)
            if tree is not None:
                ok = any(
                    _imported_name(tree, mod, "join") == "join"
                    for mod in ("os.path", "posixpath", "ntpath")
                )
    elif isinstance(func, ast.Attribute) and func.attr == "join":
        owner = func.value
        ok = (isinstance(owner, ast.Name) and owner.id in _PATH_MODULES) or (
            isinstance(owner, ast.Attribute) and owner.attr == "path"
        )
    else:
        ok = False
    return expr.args[0] if ok else None


def _base_with_sep(expr: ast.expr, ctx: _Ctx) -> bool:
    """`base + os.sep` (or + "/"), `os.path.join(base, "")`, or a local name
    assigned from one, optionally wrapped in `normcase`. `base` must be an
    absolute non-root directory (_Ctx.bases)."""
    expr = _unwrap_normcase(expr)
    if isinstance(expr, ast.Name) and expr.id in ctx.prefixes:
        return True
    join_base = _join_empty_base(expr, ctx)
    if join_base is not None:
        join_base = _unwrap_normcase(join_base)
        return (
            isinstance(join_base, ast.Name)
            and join_base.id in ctx.bases
            and not _is_bare_root_py(join_base, ctx.consts)
        )
    return (
        isinstance(expr, ast.BinOp)
        and isinstance(expr.op, ast.Add)
        and isinstance(expr.left, ast.Name)
        and expr.left.id in ctx.bases
        and not _is_bare_root_py(expr.left, ctx.consts)
        and _only_seps(expr.right, ctx.consts)
    )


def _ends_with_sep(expr: ast.expr, consts: dict[str, str], ctx: _Ctx | None = None) -> bool:
    """A constant whose last character is a path separator: a literal or
    module constant ending in / or \\, os.sep, os.path.join(CONST, ""), or a
    sum ending in one (optionally wrapped in normcase)."""
    expr = _unwrap_normcase(expr)
    join_base = _join_empty_base(expr, ctx)
    if join_base is not None:
        val = _str_value(join_base, consts)
        return (
            _is_const(join_base)
            and val != ""
            and not _is_drive_only(val)
            and not _only_seps(join_base, consts)
        )
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _is_const(expr.left) and _ends_with_sep(expr.right, consts, ctx)
    if isinstance(expr, ast.Attribute) and expr.attr == "sep":
        return isinstance(expr.value, ast.Name) and expr.value.id == "os"
    return (_str_value(expr, consts) or "").endswith(("/", "\\"))


def _only_seps(expr: ast.expr, consts: dict[str, str]) -> bool:
    """The prefix is nothing but separators (os.sep, "/", a sum of those), which
    every absolute path starts with."""
    expr = _unwrap_normcase(expr)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _only_seps(expr.left, consts) and _only_seps(expr.right, consts)
    if isinstance(expr, ast.Attribute) and expr.attr == "sep":
        return True
    value = _str_value(expr, consts)
    return value is not None and not value.strip("/\\")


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
            and _is_subject(call.args[0], ctx.names, ctx.joins)
        )
    if not (len(call.args) >= 2 and _is_subject(call.args[1], ctx.names, ctx.joins)):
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
        and _same_value(call.func.value, ctx)
        and _is_collapsed(call.func.value, ctx)
    )


def _facts(test: ast.expr, holds: bool) -> list[tuple[ast.expr, bool]]:
    """The parts of `test` known, with their values, when `test` is `holds`: a
    conjunction that holds (or a disjunction that fails) fixes every part; the
    other way round fixes none."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _facts(test.operand, not holds)
    if isinstance(test, ast.BoolOp):
        if isinstance(test.op, ast.And) != holds:
            return []
        return [fact for value in test.values for fact in _facts(value, holds)]
    return [(test, holds)]


def _relative_path(test: ast.expr, ctx: _Ctx) -> bool:
    """Exiting on `test` leaves `x.startswith("/")` true and
    `x.startswith("//")` false (a tuple of prefixes holding "//" too): a
    path on this site. Either half alone lets "//evil.test" or
    "https://evil.test" through. Browsers read "/\\evil.test" as
    "//evil.test" and drop tabs from URLs. Django and Starlette percent-encode
    both in the Location they send, so the target stays a path, but
    Werkzeug's urlsplit drops a tab after the first slash and sends
    "//evil.test": in a file that imports flask or werkzeug the check is no
    guard."""
    starts = rooted = False
    for fact, value in _facts(test, False):
        if not (
            isinstance(fact, ast.Call)
            and isinstance(fact.func, ast.Attribute)
            and fact.func.attr == "startswith"
            and isinstance(fact.func.value, ast.Name)
            and fact.func.value.id in ctx.names
            and len(fact.args) == 1
            and not fact.keywords
        ):
            continue
        arg = fact.args[0]
        choices = arg.elts if isinstance(arg, ast.Tuple) else [arg]
        prefixes = [_str_value(c, ctx.consts) for c in choices]
        if value and prefixes == ["/"]:
            starts = True
        if not value and "//" in prefixes:
            rooted = True
    if not (starts and rooted) or ctx.repo is None:
        return False
    tree = ctx.repo.tree(ctx.file)
    return tree is not None and not _imports(tree, ("flask", "werkzeug"))


def _after_option_terminator(repo: Repo, finding: Finding) -> bool:
    """True when every Python subprocess/asyncio exec call on a CWE-88 sink line
    proves all non-literal arguments lie strictly after a literal "--" option
    terminator. For variable argv lists/tuples, requires a single assignment
    with literal strings before "--" and no mutation that could insert before it."""
    if not finding.sink.file.endswith(".py"):
        return False
    tree = repo.tree(finding.sink.file)
    if tree is None:
        return False
    func = _enclosing_function(tree, finding.sink.line)
    scope = func or tree
    calls = [
        n
        for n in ast.walk(scope)
        if isinstance(n, ast.Call)
        and n.lineno <= finding.sink.line <= (n.end_lineno or n.lineno)
        and _is_py_exec_call(n)
    ]
    if not calls:
        return False
    return all(_py_exec_after_terminator(call, scope, func is not None) for call in calls)


_PY_SUBPROCESS_FUNCS = frozenset({"run", "call", "check_call", "check_output", "Popen"})


def _is_py_exec_call(call: ast.Call) -> bool:
    if not isinstance(call.func, ast.Attribute) or not isinstance(call.func.value, ast.Name):
        return False
    return (call.func.value.id == "subprocess" and call.func.attr in _PY_SUBPROCESS_FUNCS) or (
        call.func.value.id == "asyncio" and call.func.attr == "create_subprocess_exec"
    )


def _literal_prefix_before_terminator(items: list[ast.expr] | tuple[ast.expr, ...]) -> bool:
    for item in items:
        if isinstance(item, ast.Constant) and item.value == "--":
            return True
        if not (isinstance(item, ast.Constant) and isinstance(item.value, str)):
            return False
    return False


def _py_exec_after_terminator(call: ast.Call, scope: ast.AST, in_func: bool) -> bool:
    if not call.args:
        return False
    if isinstance(call.func, ast.Attribute) and call.func.attr == "create_subprocess_exec":
        return _literal_prefix_before_terminator(call.args)
    first = call.args[0]
    if isinstance(first, (ast.List, ast.Tuple)):
        return _literal_prefix_before_terminator(first.elts)
    if not (in_func and isinstance(first, ast.Name) and isinstance(scope, _FUNCS)):
        return False
    var = first.id
    args = scope.args
    params = [p for p in (*args.posonlyargs, *args.args, *args.kwonlyargs) if p is not None]
    if any(p.arg == var for p in params) or (
        (args.vararg and args.vararg.arg == var) or (args.kwarg and args.kwarg.arg == var)
    ):
        return False
    parents = {id(c): p for p in ast.walk(scope) for c in ast.iter_child_nodes(p)}
    nested_nodes: set[int] = set()
    for node in _own_nodes(scope):
        if isinstance(node, (*_FUNCS, ast.ClassDef, ast.Lambda)):
            nested_nodes.update(id(sub) for sub in ast.walk(node))
    assigns: list[ast.stmt] = []
    assign_val: ast.expr | None = None
    for node in ast.walk(scope):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and var in node.names:
            return False
        if isinstance(node, ast.Name) and node.id == var and id(node) in nested_nodes:
            return False
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == var for t in node.targets):
                assigns.append(node)
                assign_val = node.value
            elif any(
                isinstance(n, ast.Name) and n.id == var and not isinstance(n.ctx, ast.Load)
                for t in node.targets
                for n in ast.walk(t)
            ):
                return False
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.target.id == var:
                if node.value is None:
                    return False
                assigns.append(node)
                assign_val = node.value
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name) and node.target.id == var:
                if not isinstance(node.op, ast.Add):
                    return False
            elif any(isinstance(n, ast.Name) and n.id == var for n in ast.walk(node.target)):
                return False
        elif isinstance(node, ast.Delete):
            if any(
                isinstance(n, ast.Name) and n.id == var for t in node.targets for n in ast.walk(t)
            ):
                return False
        elif isinstance(node, ast.NamedExpr) and node.target.id == var:
            return False
    if len(assigns) != 1 or not isinstance(assign_val, (ast.List, ast.Tuple)):
        return False
    if assigns[0].lineno >= call.lineno:
        return False
    if not _literal_prefix_before_terminator(assign_val.elts):
        return False
    for node in ast.walk(scope):
        if isinstance(node, ast.Name) and node.id == var and isinstance(node.ctx, ast.Load):
            parent = parents.get(id(node))
            if parent is call and call.args and call.args[0] is node:
                continue
            if isinstance(parent, ast.Attribute) and parent.value is node:
                grand = parents.get(id(parent))
                if (
                    isinstance(grand, ast.Call)
                    and grand.func is parent
                    and parent.attr in ("append", "extend")
                ):
                    continue
                return False
            return False
    return True


def _no_leading_dash(test: ast.expr, ctx: _Ctx) -> bool:
    """Exiting on `test` proves the value does not start with "-". Only "-" is
    accepted, never "--", because rejecting "--" still permits single-dash flags."""
    if not ctx.direct:
        return False
    for fact, value in _facts(test, False):
        if not value:
            if (
                isinstance(fact, ast.Call)
                and isinstance(fact.func, ast.Attribute)
                and fact.func.attr == "startswith"
                and len(fact.args) == 1
                and not fact.keywords
                and isinstance(fact.args[0], ast.Constant)
                and fact.args[0].value == "-"
            ):
                subj = fact.func.value
                if (
                    isinstance(subj, ast.Call)
                    and isinstance(subj.func, ast.Attribute)
                    and subj.func.attr in ("lstrip", "strip")
                    and not subj.args
                    and not subj.keywords
                ):
                    subj = subj.func.value
                if isinstance(subj, ast.Name) and subj.id in ctx.names:
                    return True
            if (
                isinstance(fact, ast.Compare)
                and len(fact.ops) == 1
                and isinstance(fact.ops[0], ast.Eq)
                and _is_leading_char_dash(fact.left, fact.comparators[0], ctx)
            ):
                return True
        elif (
            isinstance(fact, ast.Compare)
            and len(fact.ops) == 1
            and isinstance(fact.ops[0], ast.NotEq)
            and _is_leading_char_dash(fact.left, fact.comparators[0], ctx)
        ):
            return True
    return False


def _is_leading_char_dash(left: ast.expr, right: ast.expr, ctx: _Ctx) -> bool:
    for sub, const in ((left, right), (right, left)):
        if not (isinstance(const, ast.Constant) and const.value == "-"):
            continue
        if not (
            isinstance(sub, ast.Subscript)
            and isinstance(sub.value, ast.Name)
            and sub.value.id in ctx.names
        ):
            continue
        sl = sub.slice
        if isinstance(sl, ast.Constant) and sl.value == 0 and not isinstance(sl.value, bool):
            return True
        if (
            isinstance(sl, ast.Slice)
            and (
                sl.lower is None
                or (
                    isinstance(sl.lower, ast.Constant)
                    and sl.lower.value == 0
                    and not isinstance(sl.lower.value, bool)
                )
            )
            and isinstance(sl.upper, ast.Constant)
            and sl.upper.value == 1
            and not isinstance(sl.upper.value, bool)
            and sl.step is None
        ):
            return True
    return False


def _no_separators(test: ast.expr, ctx: _Ctx) -> bool:
    """Exiting on `test` leaves "/" and "\\" out of x, and ".." out of it or x
    not starting with ".": a single name that cannot climb, wherever it is joined
    (langflow's `if "/" in flow_id or "\\" in flow_id or flow_id.startswith("."):
    raise`). One missing half lets "..\\x", "../x" or ".." through."""
    seen: dict[str, set[str]] = {}
    for fact, value in _facts(test, False):
        if value:
            continue
        if (
            isinstance(fact, ast.Compare)
            and len(fact.ops) == 1
            and isinstance(fact.ops[0], ast.In)
            and isinstance(fact.comparators[0], ast.Name)
            and fact.comparators[0].id in ctx.names
            and isinstance(fact.left, ast.Constant)
            and fact.left.value in ("/", "\\", "..")
        ):
            seen.setdefault(fact.comparators[0].id, set()).add(fact.left.value)
        elif (
            isinstance(fact, ast.Call)
            and isinstance(fact.func, ast.Attribute)
            and fact.func.attr == "startswith"
            and isinstance(fact.func.value, ast.Name)
            and fact.func.value.id in ctx.names
            and len(fact.args) == 1
            and isinstance(fact.args[0], ast.Constant)
            and fact.args[0].value == "."
        ):
            seen.setdefault(fact.func.value.id, set()).add("..")
    return any(found == {"/", "\\", ".."} for found in seen.values())


# Path classes whose is_absolute() and parts follow the platform's own rules, so they
# see "\\" as a separator on Windows. PurePosixPath does not.
_NATIVE_PATHS = frozenset({"Path", "PurePath", "pathlib.Path", "pathlib.PurePath"})


def _no_climb(test: ast.expr, ctx: _Ctx) -> bool:
    """Exiting on `test` leaves ".." out of x and x relative: a path that may name a
    subfolder but cannot climb out of what it is joined onto (`if os.path.isabs(p) or
    ".." in p: raise`). ".." must be out of the text, or out of Path(x).parts, which
    splits on both separators. Relative must hold for "\\" as well as "/":
    os.path.isabs(x), Path(x).is_absolute(), or x.startswith of both. One missing half
    lets "../x", "/etc/passwd" or, on Windows, "\\srv\\x" through."""
    no_dots: set[str] = set()
    not_rooted: dict[str, set[str]] = {}
    for fact, value in _facts(test, False):
        if value:
            continue
        name = _dotdot_subject(fact, ctx)
        if name:
            no_dots.add(name)
            continue
        name, prefixes = _rooted_subject(fact, ctx)
        if name:
            not_rooted.setdefault(name, set()).update(prefixes)
    return any(not_rooted.get(name, set()) >= {"/", "\\"} for name in no_dots)


def _native_path_of(expr: ast.expr, ctx: _Ctx) -> str | None:
    """x, for `Path(x)` or another native path class called on a name of ctx's."""
    if (
        isinstance(expr, ast.Call)
        and _dotted(expr.func) in _NATIVE_PATHS
        and len(expr.args) == 1
        and not expr.keywords
        and isinstance(expr.args[0], ast.Name)
        and expr.args[0].id in ctx.names
    ):
        return expr.args[0].id
    return None


def _dotdot_subject(fact: ast.expr, ctx: _Ctx) -> str | None:
    """x, for `".." in x` or `".." in Path(x).parts`."""
    if not (
        isinstance(fact, ast.Compare)
        and len(fact.ops) == 1
        and isinstance(fact.ops[0], ast.In)
        and isinstance(fact.left, ast.Constant)
        and fact.left.value == ".."
    ):
        return None
    where = fact.comparators[0]
    if isinstance(where, ast.Name) and where.id in ctx.names:
        return where.id
    if isinstance(where, ast.Attribute) and where.attr == "parts":
        return _native_path_of(where.value, ctx)
    return None


def _rooted_subject(fact: ast.expr, ctx: _Ctx) -> tuple[str | None, set[str]]:
    """(x, the roots it rules out) for os.path.isabs(x) and Path(x).is_absolute(),
    which rule out both, or x.startswith of "/", "\\" or a tuple of them."""
    both = {"/", "\\"}
    if not isinstance(fact, ast.Call) or fact.keywords:
        return None, set()
    func = fact.func
    if _dotted(func) == "os.path.isabs" and len(fact.args) == 1:
        arg = fact.args[0]
        return (
            (arg.id, both) if isinstance(arg, ast.Name) and arg.id in ctx.names else (None, set())
        )
    if isinstance(func, ast.Attribute) and func.attr == "is_absolute" and not fact.args:
        name = _native_path_of(func.value, ctx)
        return (name, both) if name else (None, set())
    if (
        isinstance(func, ast.Attribute)
        and func.attr == "startswith"
        and isinstance(func.value, ast.Name)
        and func.value.id in ctx.names
        and len(fact.args) == 1
    ):
        arg = fact.args[0]
        choices = arg.elts if isinstance(arg, ast.Tuple) else [arg]
        prefixes = {_str_value(c, ctx.consts) for c in choices}
        return func.value.id, prefixes & both
    return None, set()


def _imports(tree: ast.Module, packages: tuple[str, ...]) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(a.name.split(".")[0] in packages for a in node.names):
                return True
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            if (node.module or "").split(".")[0] in packages:
                return True
    return False


def _django_url_check(call: ast.Call, ctx: _Ctx) -> bool:
    """`url_has_allowed_host_and_scheme(x, allowed_hosts=...)` from
    django.utils.http (is_safe_url before Django 4.0), called by a name
    imported from there or by its dotted path. It rejects other hosts, "//",
    backslash and control-character tricks and unsafe schemes. The allowed
    hosts must not come from the value itself: {urlparse(x).netloc} lets
    every host through."""
    if ctx.repo is None:
        return False
    func = call.func
    if isinstance(func, ast.Attribute):
        if not (func.attr in _DJANGO_URL_CHECKS and _dotted(func.value) == "django.utils.http"):
            return False
    elif isinstance(func, ast.Name):
        tree = ctx.repo.tree(ctx.file)
        if tree is None or _imported_name(tree, "django.utils.http", func.id) not in (
            _DJANGO_URL_CHECKS
        ):
            return False
    else:
        return False
    url = (
        call.args[0]
        if call.args
        else next((k.value for k in call.keywords if k.arg == "url"), None)
    )
    if not (isinstance(url, ast.Name) and url.id in ctx.names):
        return False
    hosts = [*call.args[1:], *(k.value for k in call.keywords if k.arg != "url")]
    return not any(
        isinstance(n, ast.Name) and n.id in ctx.names for h in hosts for n in ast.walk(h)
    )


def _dotted(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        base = _dotted(expr.value)
        return None if base is None else f"{base}.{expr.attr}"
    return None


def _imported_name(tree: ast.Module, module: str, local: str) -> str | None:
    """The original name of `local` when the module does `from module import
    name [as local]`, else None."""
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == module:
            for alias in node.names:
                if (alias.asname or alias.name) == local:
                    return alias.name
    return None


def _in_url_path_after_base(func: ast.AST, sink_line: int, names: set[str]) -> bool:
    """True when an HTTP call at `sink_line` uses `names` only inside an f-string
    path component strictly after a base URL expression and a literal '/'."""
    def _is_path_only_fstring(expr: ast.expr) -> bool:
        if not isinstance(expr, ast.JoinedStr) or not expr.values:
            return False
        seen_base = False
        seen_path_sep = False
        used_tainted = False
        for i, part in enumerate(expr.values):
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                text = part.value
                if not seen_base and _URL_PREFIX.match(text):
                    seen_base = True
                    seen_path_sep = True
                elif seen_base and "/" in text:
                    seen_path_sep = True
                elif i == 0 and text and "://" in text:
                    seen_base = True
            elif isinstance(part, ast.FormattedValue):
                part_names = _load_names(part.value)
                if part_names & names:
                    if not seen_path_sep:
                        return False
                    used_tainted = True
                elif i == 0:
                    seen_base = True
                elif not seen_base:
                    return False
        return used_tainted

    matched = False
    for node in ast.walk(func):
        if not isinstance(node, ast.Call):
            continue
        if not (node.lineno <= sink_line <= (node.end_lineno or node.lineno)):
            continue
        url_args: list[ast.expr] = []
        if node.args:
            url_args.append(node.args[0])
        for kw in node.keywords:
            if kw.arg == "url":
                url_args.append(kw.value)
        for uarg in url_args:
            if uarg.lineno <= sink_line <= (uarg.end_lineno or uarg.lineno) and (_load_names(uarg) & names):
                if not _is_path_only_fstring(uarg):
                    return False
                matched = True
    return matched


def _type_shape(call: ast.Call, names: set[str], numbers: bool = True) -> bool:
    """`x.isdigit()`, `isalnum()`, `isidentifier()`, or, when `numbers`,
    `isinstance(x, int)` with only numeric or bool types."""
    if isinstance(call.func, ast.Attribute):
        return call.func.attr in _SHAPE_METHODS and _is_subject(call.func.value, names)
    if not (numbers and isinstance(call.func, ast.Name) and call.func.id == "isinstance"):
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


def _is_subject(
    expr: ast.expr,
    names: set[str] | frozenset[str],
    joins: frozenset[str] = frozenset(),
    inner: set[str] | None = None,
    allow_expanduser: bool = False,
) -> bool:
    """`x` itself, or x passed through realpath, abspath, normpath, Path(...) or
    .resolve(), which name the same file. With `joins`, also os.path.join(BASE,
    ..., x) or Path(BASE, ..., x) whose leading arguments are one of those bases:
    the join the sink reads, with x among `inner` (default `names`). A join with
    another base, or a check of a join when the sink reads x itself, is a
    different file. With `allow_expanduser`, `.expanduser()` is unwrapped too."""
    if isinstance(expr, ast.Name):
        return expr.id in names
    if not isinstance(expr, ast.Call):
        return False
    base = _join_base(expr)
    if base is not None:
        return base in joins and _is_subject(
            expr.args[-1], names if inner is None else inner, allow_expanduser=allow_expanduser
        )
    name = _call_name(expr)
    if allow_expanduser and name == "expanduser" and not expr.keywords:
        if isinstance(expr.func, ast.Attribute) and not expr.args:
            return _is_subject(expr.func.value, names, joins, inner, allow_expanduser)
        if len(expr.args) == 1 and (
            isinstance(expr.func, ast.Name)
            or (
                isinstance(expr.func, ast.Attribute)
                and (
                    (isinstance(expr.func.value, ast.Name) and expr.func.value.id in _PATH_MODULES)
                    or (
                        isinstance(expr.func.value, ast.Attribute)
                        and expr.func.value.attr == "path"
                    )
                )
            )
        ):
            return _is_subject(expr.args[0], names, joins, inner, allow_expanduser)
        return False
    if name not in _NORMALIZERS:
        return False
    if isinstance(expr.func, ast.Attribute) and expr.func.attr == "resolve":
        return _is_subject(expr.func.value, names, joins, inner, allow_expanduser)
    return len(expr.args) == 1 and _is_subject(expr.args[0], names, joins, inner, allow_expanduser)


def _join_base(call: ast.Call) -> str | None:
    """For os.path.join(B, ..., x) (posixpath, ntpath, or join imported from one)
    or Path(B, ..., x), the leading arguments as one comparable string; else None.
    str.join is not one."""
    func = call.func
    if len(call.args) < 2 or call.keywords or any(isinstance(a, ast.Starred) for a in call.args):
        return None
    if isinstance(func, ast.Name):
        path_join = func.id in ("join", "Path", "PurePath", "PurePosixPath")
    elif isinstance(func, ast.Attribute) and func.attr == "join":
        owner = func.value
        path_join = (isinstance(owner, ast.Name) and owner.id in _PATH_MODULES) or (
            isinstance(owner, ast.Attribute) and owner.attr == "path"
        )
    else:
        path_join = isinstance(func, ast.Attribute) and func.attr in ("Path", "PurePath")
    return "|".join(ast.dump(a) for a in call.args[:-1]) if path_join else None


def _sink_direct(snippet: str, var: str) -> bool:
    """Whether the sink expression is var itself, maybe inside realpath() and the
    like, which name the same file."""
    try:
        expr = ast.parse(snippet.strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return _is_subject(_unwrap_path(expr), {var})


def _sink_joins(snippet: str, var: str) -> frozenset[str]:
    """The base of the join the sink expression reads, when it is
    os.path.join(BASE, ..., var), maybe inside realpath() and the like."""
    try:
        expr = ast.parse(snippet.strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return frozenset()
    while isinstance(expr, ast.Call) and _join_base(expr) is None:
        if _call_name(expr) not in _NORMALIZERS:
            return frozenset()
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "resolve":
            expr = expr.func.value
        elif len(expr.args) == 1:
            expr = expr.args[0]
        else:
            return frozenset()
    if not isinstance(expr, ast.Call):
        return frozenset()
    base = _join_base(expr)
    if base is None or not _is_subject(expr.args[-1], {var}):
        return frozenset()
    return frozenset({base})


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


# ---------------------------------------------------------------------------
# TypeScript, JavaScript and Go
#
# The same check, on a language-neutral form of each function in the sink's
# file: ts/extract.js builds it in guard mode (the bundled TypeScript compiler's
# parser) and _GoFile builds it from tree-sitter-go. A file that does not parse,
# or a parser that is not installed, keeps every finding in it.
#
# A file's form is {"lang", "funcs"}; each function is
#   {"start", "end", "locals", "stores": [[name, line, nested]], "loops":
#    [[start, end]], "body": [stmt], "params", "returns", "wrapped"?,
#    "http_calls"?: [[line, {"var"} | {"obj", "text"}]], "obj_escapes"?: [name],
#    "arr_refs"?: {name: [line]}}
# where a store is any write or declaration of a name (an element or property
# write counts against its root name), `nested` marks one inside a closure, which
# may run at any time, and a statement is
#   {"line", "end", "blocks": [[stmt]], "assigns": [assign]} plus, for an if,
#   "kind": "if", "test", "exits" (the then-branch's last statement leaves),
#   "init" (Go's `if init; cond`), with blocks [then, else], for a return,
#   "kind": "return", "ret" ("false" for a value never true, "nil", "error" for
#   one never nil, else "other"), "test" (the check the value is, or None), and
#   optional TS/JS metadata "ret_text", "ret_var", "ret_abs", or "ret_obj_vars",
#   and for a standalone validator call statement,
#   "kind": "call_stmt", "name", "args" ([ident]).
# "params" are the positional parameters (None for one that is not a plain name),
# "returns" counts the function's own return statements, and "wrapped" marks a
# function whose call may return something else than its body does: an async
# function, a generator or a decorated one, a method or a function whose name is
# assigned (either may be replaced), or a Go function with named results or a
# defer (a deferred call may change the results, or recover from the panic a
# check exits with).
# An assign is {"line", "targets", "value", "reads"?, "decl"?, "array_elems"?}, the value one of
# {"copy": name}, {"collapse": true, "abs"?, "reads"?} (realpath, path.resolve,
# filepath.Clean and the like), {"rel": {"target", "base_reads", "base_root", "flavor"}}
# (path.relative), {"base_sep": {"base", "abs", "reads", "expr"?}}, {"bare_root": true},
# {"obj": {"dynamic", "routing"}}, {"url": name} (new URL(name), url.Parse(name)),
# or {"slot", "nil", "test"}: the target at `slot` is true (nil when "nil")
# exactly when "test" holds, as for `ok := ALLOWED.includes(x)` or Go's
# `_, err := strconv.Atoi(x)`. A collapse names in "of" the one value it is handed
# that is not a constant. Go's `err := check(x)` is {"slot": 0, "call"}: the test
# of err says whether the call returned nil.
#
# A test is {"not": t}, {"and": [t]}, {"or": [t]}, {"var": name, "nil": bool}
# (a boolean name, or Go's `err == nil`), {"is_abs": name, "flavor"} (path.isAbsolute),
# {"eq_vars": [a, b]}, {"eq_base": {"abs", "reads", "expr"}, "s"}, or a closed shape that
# holds when the value passed, on a subject "s" = {"name", "collapsed"?, "host"?}:
#   {"member": true, "eq"?}  equal to an element of a constant collection: an array,
#                     Set, Go map or slice literal, or such a file-level constant
#                     that the file never writes or hands out ("eq" holds the literal
#                     when known),
#   {"prefix": {"value", "sep", "uses_sep"?, "base_ref"?}}  starts with a constant or
#                     untainted absolute base: its value when known, and whether it is a
#                     constant that ends in a path separator,
#   {"regex": pattern, "flags"}  matches a literal or constant pattern,
#   {"type": true}    is a number (Number.isInteger, typeof "number", a Go
#                     strconv.Atoi that returned no error),
#   {"string_type": true}  is a JS string (typeof === "string"), only for CWE-943.
# {"scheme": s} compares only the scheme of a URL (u.protocol, Go's u.Scheme). It
# is never a guard, and is only named as a near miss (_ir_near_misses).
# Any other call is {"call": {"line", "col", "args", "arg_reads"?, "arg_roots"?},
# "nil"?}: its callee's name token, where a call edge starts, and each argument's
# subject or None. It holds when the call returns true (nil when "nil"), and
# proves a check only when the edge leads to a repo function that makes one
# (_Foreign.helper, _ir_helper).
# The producers resolve constants, so every shape here is already closed; the
# soundness rules that depend on the finding (its class, its variable, `..`
# collapsed) are applied below, as for Python. A shape never counts for SSRF when
# it only proves the value is a number: http://2130706433/ is 127.0.0.1.
# ---------------------------------------------------------------------------

_TS_EXTS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
_FOREIGN_EXTS = (*_TS_EXTS, ".go", *JVM_EXTS)
_IDENT = re.compile(r"(?<![\w$])[A-Za-z_$][\w$]*")


class _Foreign:
    """The forms of the TypeScript, JavaScript and Go sink files, built on first
    use, and the call edges out of them. Batches TS/JS files passed to ensure(),
    and batches newly discovered callee files once per wave when a helper lookup
    needs them."""

    def __init__(self, root: Path, findings: list[Finding], edges: list[CallEdge]):
        self.root = Path(root)
        sinks = {f.sink.file for f in findings if f.sink.file.endswith(_FOREIGN_EXTS)}
        self.calls: dict[tuple[str, int, int], list[CallEdge]] = {}
        for e in edges:
            if not findings or e.file in sinks:
                self.calls.setdefault((e.file, e.line, e.col), []).append(e)
        self.ts_files = sorted(f for f in sinks if f.endswith(_TS_EXTS))
        self.ts: dict | None = None
        self.ts_callees_scanned: set[str] = set()
        self.go: dict[str, dict | None] = {}
        self.go_trees: dict[Path, object] = {}
        self.jvm: dict[str, dict | None] = {}
        self.helpers: dict[tuple, tuple[str, frozenset[int]] | None] = {}

    def go_tree(self, path: Path):
        if path not in self.go_trees:
            self.go_trees[path] = _go_parse(path, self.root)
        return self.go_trees[path]

    def ensure(self, rels) -> None:
        """Fetch guard facts for any TS/JS files in `rels` not yet loaded."""
        loaded = self.ts if self.ts is not None else {}
        wanted = sorted({r for r in rels if r.endswith(_TS_EXTS)} - loaded.keys())
        if not wanted:
            return
        if self.ts is None:
            self.ts = self._ts_facts(sorted(set(self.ts_files) | set(wanted)))
        else:
            self.ts.update(self._ts_facts(wanted))

    def _load_ts_callees(self) -> None:
        if not self.ts:
            return
        new_files = set(self.ts) - self.ts_callees_scanned
        if not new_files:
            return
        self.ts_callees_scanned |= new_files
        wanted = set()
        for file in new_files:
            form = self.ts.get(file)
            if not form:
                continue
            for call in _ir_calls(form):
                for e in self.calls.get((file, call["line"], call["col"]), []):
                    if e.callee_file:
                        wanted.add(e.callee_file)
        more = sorted({f for f in wanted if f.endswith(_TS_EXTS)} - self.ts.keys())
        if more:
            self.ts.update(self._ts_facts(more))

    def facts(self, rel: str) -> dict | None:
        if rel.endswith(_TS_EXTS):
            if self.ts is None:
                self.ts = self._ts_facts(sorted(set(self.ts_files) | {rel}))
            elif rel not in self.ts:
                self.ts.update(self._ts_facts([rel]))
            return self.ts.get(rel)
        if rel.endswith(JVM_EXTS):
            if rel not in self.jvm:
                self.jvm[rel] = jvm_facts(self.root / rel, self.root)
            return self.jvm[rel]
        if rel not in self.go:
            # A package-level var is shared by every file in the directory's package,
            # so all of them are read to tell whether a collection is a constant.
            path = self.root / rel
            tree = self.go_tree(path)
            siblings = [self.go_tree(p) for p in sorted(path.parent.glob("*.go")) if p != path]
            try:
                self.go[rel] = _GoFile(tree, siblings).facts() if tree is not None else None
            except RecursionError:  # nesting deeper than Python's stack
                self.go[rel] = None
        return self.go[rel]

    def _ts_facts(self, files: list[str]) -> dict:
        try:
            return resolve_ts.guard_facts(self.root, files)
        except resolve_ts.ResolverError:
            return {f: None for f in files}

    def helper(
        self,
        file: str,
        call: dict,
        i: int,
        cwe: str,
        nil: bool,
        direct: bool = True,
        arity: int = 1,
    ) -> tuple[str, frozenset[int]] | None:
        """(kind, base_param_indices) for the function that `call` in `file` resolves
        to when it checks its i-th parameter before returning true (nil when `nil`),
        or None. `base_param_indices` names any other parameters used as the base of
        a path.relative() or absolute-prefix check, so callers can reject tainted bases."""
        found = self.calls.get((file, call["line"], call["col"]), [])
        if len(found) != 1 or found[0].how != "type-resolved" or not found[0].callee_file:
            return None
        edge = found[0]
        key = (edge.callee_file, edge.callee_line, i, cwe, nil, direct, arity)
        if key not in self.helpers:
            self.helpers[key] = None
            if edge.callee_file.endswith(_TS_EXTS) and (
                self.ts is None or edge.callee_file not in self.ts
            ):
                self._load_ts_callees()
            facts = (
                self.facts(edge.callee_file) if edge.callee_file.endswith(_FOREIGN_EXTS) else None
            )
            funcs = [f for f in facts["funcs"] if f["start"] == edge.callee_line] if facts else []
            # A malformed form is no helper.
            with contextlib.suppress(KeyError, IndexError, TypeError, ValueError, RecursionError):
                if len(funcs) == 1:
                    lang = facts["lang"]
                    self.helpers[key] = _ir_helper(funcs[0], i, cwe, nil, lang, direct, arity=arity)
        return self.helpers[key]


def _ir_calls(form):
    """Every call leaf ({"line", "col", "args"}) in a file's form."""
    stack = [form]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if isinstance(node.get("call"), dict):
                yield node["call"]
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def _ir_flow_tainted(flow: list[FlowStep], file: str) -> frozenset[str]:
    names: set[str] = set()
    for step in flow:
        if step.file != file:
            continue
        text = step.snippet
        for m in _IDENT.finditer(text):
            i = m.start()
            if text[i - 1 : i] == "." and text[max(0, i - 3) : i] != "...":
                continue
            names.add(m.group())
    return frozenset(names)


def _ir_all_assigns(block: list[dict], until_line: int) -> list[dict]:
    out: list[dict] = []
    for stmt in block:
        if stmt["line"] > until_line:
            continue
        out.extend(stmt.get("assigns", ()))
        for sub in stmt.get("blocks", ()):
            out.extend(_ir_all_assigns(sub, until_line))
    return out


def _ir_http_options_safe(
    func: dict,
    var: str,
    sink_line: int,
    sink_snippet: str,
    dominating: list[dict],
    tainted: set[str],
) -> bool:
    """True when the sole http/https .request/.get call on `sink_line` passes an
    object literal (inline or assigned once without mutation/escape) with no
    spread, computed key, accessor/method, or tainted routing field."""
    calls = [entry for line, entry in func.get("http_calls", ()) if line == sink_line]
    if len(calls) != 1:
        return False
    entry = calls[0]
    if "obj" in entry:
        if sink_snippet.strip() != entry.get("text"):
            return False
        obj = entry["obj"]
    elif entry.get("var") == var:
        if var in func.get("obj_escapes", ()):
            return False
        assigns = [a for s in dominating for a in s.get("assigns", ()) if var in a["targets"]]
        if len(assigns) != 1:
            return False
        last = assigns[0]
        obj = (last["value"] or {}).get("obj")
        if obj is None or _ir_reassigned(func, var, last["line"], sink_line):
            return False
    else:
        return False
    if obj.get("dynamic"):
        return False
    return not (set(obj.get("routing", ())) & tainted)


def _ir_find_return(block: list[dict], line: int) -> list[dict]:
    found: list[dict] = []
    stack = list(block)
    while stack:
        stmt = stack.pop()
        if stmt.get("kind") == "return" and stmt["line"] <= line <= stmt["end"]:
            found.append(stmt)
        for sub in stmt.get("blocks", ()):
            stack.extend(sub)
    return found


def _ir_returns_absolute(func: dict, var: str, step: FlowStep) -> bool:
    rets = _ir_find_return(func["body"], step.line)
    if len(rets) != 1:
        return False
    ret = rets[0]
    text = step.snippet.strip()
    ret_text = ret.get("ret_text")
    if ret.get("ret_abs"):
        return ret.get("ret_var") == var and ret_text is not None and text == ret_text
    if ret.get("ret_var") == var:
        if text != var:
            return False
    elif ret.get("ret_obj_vars") == [var]:
        if text != var and (ret_text is None or text != ret_text):
            return False
    else:
        return False
    found, dominating = _ir_dominating(func["body"], step.line)
    if not found:
        return False
    for stmt in dominating:
        for a in stmt.get("assigns", ()):
            if a["targets"] == [var] and (a["value"] or {}).get("abs"):
                if not _ir_reassigned(func, var, a["line"], step.line):
                    return True
    return False


_IR_DECODE_CALL_RE = re.compile(r"\b(?:decodeURIComponent|decodeURI|unescape)\s*\(")


def _ir_decoded(snippet: str) -> bool:
    return bool(_IR_DECODE_CALL_RE.search(snippet))


def _ir_guarded(facts: dict, flow: list[FlowStep], cwe: str, foreign: _Foreign) -> bool:
    sink = flow[-1]
    funcs = [f for f in facts["funcs"] if f["start"] <= sink.line <= f["end"]]
    if not funcs:
        return False
    func = max(funcs, key=lambda f: (f["start"], -f["end"]))
    var = _ir_sink_var(func, flow, allow_other_params=True)
    if var is None:
        return False
    tainted = _ir_flow_tainted(flow, sink.file)

    def helper(call: dict, i: int, nil: bool, direct: bool, arity: int = 1):
        return foreign.helper(sink.file, call, i, cwe, nil, direct, arity=arity)

    if cwe != "CWE-22":
        return bool(
            _ir_guard(
                func,
                var,
                sink.line,
                cwe,
                facts["lang"],
                helper,
                direct=_ir_sink_direct(sink.snippet, var),
                tainted=tainted,
            )[0]
        )
    if (
        _ir_returns_absolute(func, var, sink)
        and _ir_guard(
            func, var, sink.line, cwe, facts["lang"], helper, direct=True, tainted=tainted
        )[0]
    ):
        return True
    kind, _ = _ir_guard(
        func, var, sink.line, cwe, facts["lang"], helper, direct=False, tainted=tainted
    )
    if kind == "separator" and _ir_decoded(sink.snippet):
        return False
    return bool(kind)


def _ir_check(facts: dict, finding: Finding, foreign: _Foreign) -> tuple[str | None, int]:
    """(guard kind, guard line) for the finding's sink, or (None, 0): _check on the
    language-neutral form."""
    flow = finding.flow
    sink_line = flow[-1].line
    funcs = [f for f in facts["funcs"] if f["start"] <= sink_line <= f["end"]]
    if not funcs:
        return None, 0
    func = max(funcs, key=lambda f: (f["start"], -f["end"]))
    var = _ir_sink_var(func, flow)
    if var is None:
        return None, 0
    tainted = _ir_flow_tainted(flow, finding.sink.file)
    if finding.cwe == "CWE-918" and finding.rule.startswith("ts-ssrf."):
        found, dominating = _ir_dominating(func["body"], sink_line)
        if found:
            closed_tainted = _ir_close_tainted(
                tainted | {var}, _ir_all_assigns(func["body"], sink_line)
            )
            if _ir_http_options_safe(
                func, var, sink_line, flow[-1].snippet, dominating, closed_tainted
            ):
                return "http-options", sink_line

    def helper(call: dict, i: int, nil: bool, direct: bool, arity: int = 1):
        return foreign.helper(finding.sink.file, call, i, finding.cwe, nil, direct, arity=arity)

    direct = (
        _ir_nosql_value_direct(flow[-1].snippet)
        if finding.cwe == "CWE-943"
        else _ir_sink_direct(flow[-1].snippet, var)
    )
    kind, line = _ir_guard(
        func, var, sink_line, finding.cwe, facts["lang"], helper, direct=direct, tainted=tainted
    )
    if not kind and finding.cwe == "CWE-88":
        return _ir_cwe88_var_array_guard(func, var, sink_line, facts["lang"], helper, tainted)
    return kind, line


def _ir_cwe88_var_array_guard(
    func: dict,
    var: str,
    sink_line: int,
    lang: str,
    helper,
    tainted: frozenset[str],
) -> tuple[str | None, int]:
    """Prove a JS/TS variable argv array passed to a CWE-88 CLI sink is safe:
    local single declaration, used only once at `sink_line` (no aliasing, escape,
    or mutation), and either all elements before literal "--" are string literals
    or every non-literal element before "--" passes a CWE-88 guard."""
    if lang not in ("typescript", "javascript"):
        return None, 0
    if var in (func.get("params") or ()):
        return None, 0
    stores = [s for s in func.get("stores", ()) if s[0] == var]
    if len(stores) != 1 or stores[0][2]:
        return None, 0
    if (func.get("arr_refs") or {}).get(var) != [sink_line]:
        return None, 0
    found, dominating = _ir_dominating(func["body"], sink_line)
    if not found:
        return None, 0
    matches = [
        a
        for stmt in dominating
        for a in stmt.get("assigns", ())
        if var in a.get("targets", ())
        and a.get("decl")
        and a["line"] < sink_line
        and "array_elems" in a
    ]
    if len(matches) != 1:
        return None, 0
    assign = matches[0]
    elems = assign["array_elems"]
    pre_term: list[dict] = []
    for el in elems:
        if el.get("lit") == "--":
            if all(p.get("lit") is not None for p in pre_term):
                return "option-terminator", assign["line"]
            break
        pre_term.append(el)
    if any(el.get("other") for el in pre_term):
        return None, 0
    el_vars = list(dict.fromkeys(el["var"] for el in pre_term if el.get("var")))
    if not el_vars:
        return None, 0
    first_kind: str | None = None
    first_line = 0
    for el_var in el_vars:
        k, gl = _ir_guard(
            func, el_var, assign["line"], "CWE-88", lang, helper, direct=True, tainted=tainted
        )
        if not k:
            return None, 0
        if first_kind is None:
            first_kind, first_line = k, gl
    return first_kind, first_line


def _ir_return_is_non_nil_err(func: dict, ret: dict) -> bool:
    """True when `ret` returns an error variable proven non-nil by an enclosing `if`."""
    err_var = ret.get("err_var")
    if not err_var:
        return False
    line = ret["line"]
    for stmt in _ir_enclosing_ifs(func["body"], line):
        if line <= stmt["line"]:
            continue
        if ({"var": err_var, "nil": True}, False) not in _ir_facts(stmt["test"], True):
            continue
        init_stores = sum(
            1 for a in stmt.get("init", ()) for t in a.get("targets", ()) if t == err_var
        )
        same_line_stores = sum(
            1 for n, sl, _ in func["stores"] if n == err_var and sl == stmt["line"]
        )
        if same_line_stores > init_stores:
            continue
        if not _ir_reassigned(func, err_var, stmt["line"], line):
            return True
    return False


def _ir_helper(
    func: dict,
    i: int,
    cwe: str,
    nil: bool,
    lang: str,
    direct: bool = True,
    arity: int = 1,
) -> tuple[str, frozenset[int]] | None:
    """_returns_checked on the neutral form: ("helper", base_params) when every return
    of a value that may pass (true, or nil when `nil`) is a closed-shape check on the
    i-th parameter or sits behind one, and the function never stores to it; else None.
    A wrapped function fails, as does a form that does not hold every return the
    function has, and a return that shares a line with another statement, which
    the line-based checks cannot tell apart from it."""
    if arity > 1:
        if not nil or not func.get("error_return") or func.get("result_count") != arity:
            return None
    elif func.get("result_count") not in (None, 1):
        return None
    params = func.get("params") or []
    if func.get("wrapped") or i >= len(params) or params[i] is None:
        return None
    param = params[i]
    if any(name == param for name, _, _ in func["stores"]):
        return None
    returns, others = [], []
    stack = [(s, ()) for s in func["body"]]
    while stack:
        stmt, above = stack.pop()
        (returns if stmt.get("kind") == "return" else others).append((stmt, above))
        for block in stmt.get("blocks", ()):
            stack += [(s, (*above, id(stmt))) for s in block]
    if not returns or len(returns) != func.get("returns"):
        return None
    passing = [
        (r, above)
        for r, above in returns
        if not (
            (r["ret"] == "error" or (nil and _ir_return_is_non_nil_err(func, r)))
            if nil
            else r["ret"] == "false"
        )
    ]
    if not passing:
        return None
    base_params: set[int] = set()
    for ret, above in passing:
        line = ret["line"]
        for stmt, _ in [*returns, *others]:
            if stmt is not ret and id(stmt) not in above and stmt["line"] <= line <= stmt["end"]:
                return None
        used_bases: set[str] = set()
        if not _ir_guard(
            func,
            param,
            line,
            cwe,
            lang,
            None,
            None if nil else ret,
            direct,
            used_bases=used_bases,
        )[0]:
            return None
        for idx, pname in enumerate(params):
            if idx != i and pname in used_bases:
                base_params.add(idx)
    return "helper", frozenset(base_params)


def _ir_safe_fallback(stmt: dict, var: str) -> bool:
    """True when an `if` with no `else` overwrites `var` on its last statement
    with a constant literal or unshadowed file-level constant."""
    if stmt.get("kind") != "if" or stmt["exits"] or len(stmt.get("blocks") or ()) != 1:
        return False
    if "." in var:
        return False
    then = stmt["blocks"][0]
    if not then:
        return False
    last = then[-1]
    if last.get("blocks"):
        return False
    assigns = last.get("assigns") or ()
    if not assigns:
        return False
    assign = assigns[-1]
    if assign.get("decl"):
        return False
    return assign.get("targets") == [var] and bool((assign.get("value") or {}).get("const"))


def _ir_guard(
    func: dict,
    var: str,
    sink_line: int,
    cwe: str,
    lang: str,
    helper,
    ret: dict | None = None,
    direct: bool = True,
    tainted: frozenset[str] = frozenset(),
    used_bases: set[str] | None = None,
) -> tuple[str | None, int]:
    """(guard kind, guard line) for `var` protecting line `sink_line` of `func`, or
    (None, 0). `helper(call, i, nil)` judges a call to a repo function; None inside a
    helper, which follows no further helper and lets a name assigned once from a
    collapsing call on the checked value count as it. `ret`, a return statement
    at the line, may hold the check itself. `direct`: the sink reads var itself, so
    a containment (prefix) check on it covers the sink (_same_value)."""
    found, dominating = _ir_dominating(func["body"], sink_line)
    if not found:
        return None, 0
    ctx_at = functools.partial(
        _ir_ctx,
        func,
        dominating,
        var,
        sink_line,
        cwe,
        lang,
        helper,
        direct=direct,
        tainted=tainted,
        used_bases=used_bases,
    )
    if ret is not None:
        kind = _passes(ret.get("test"), ctx_at(ret))
        if kind:
            return kind, ret["line"]
    # Stores are counted from the line before the branch that is known to run (the
    # one after an exiting then-branch, or the then-branch itself), so an else
    # branch or a store sharing the check's line is never skipped.
    for stmt in dominating:
        if stmt.get("kind") != "if":
            continue
        exits = bool(stmt["exits"])
        fallback = not exits and stmt["end"] < sink_line and _ir_safe_fallback(stmt, var)
        if not exits and not fallback:
            continue
        kind = _passes({"not": stmt["test"]}, ctx_at(stmt))
        after = stmt["blocks"][0][-1]["end"] - 1 if exits else stmt["end"]
        if kind and not _ir_reassigned(func, var, after, sink_line):
            return kind, stmt["line"]
    # The sink inside the branch a check selects: `if (ALLOWED.includes(h)) fetch(h)`.
    for stmt in _ir_enclosing_ifs(func["body"], sink_line):
        kind = _passes(stmt["test"], ctx_at(stmt))
        if kind and not _ir_reassigned(func, var, stmt["line"] - 1, sink_line):
            return kind, stmt["line"]
    return None, 0


def _ir_ctx(
    func: dict,
    dominating: list[dict],
    var: str,
    sink_line: int,
    cwe: str,
    lang: str,
    helper,
    stmt: dict,
    direct: bool = True,
    tainted: frozenset[str] = frozenset(),
    used_bases: set[str] | None = None,
) -> "_IrCtx":
    """What the test of `stmt`, one of `dominating` or around the sink, may assume."""
    before = [s for s in dominating if s["end"] < stmt["line"]]
    init = stmt.get("init", [])
    assigns = [a for s in before for a in s.get("assigns", ())] + init
    ctx = _IrCtx(
        func, var, stmt["line"], sink_line, cwe, lang, assigns, helper, tainted, used_bases
    )
    ctx.direct = direct
    # Go's `if x := other; ...` tests a new x, not the one the sink reads.
    shadowed = {t for a in init for t in a["targets"]}
    ctx.names -= shadowed
    ctx.collapsed -= shadowed
    return ctx


# Calls at a TypeScript or JavaScript sink that decode their one argument. Go's URL
# decoders return an error too, so they never sit inside a sink expression.
_IR_DECODERS = re.compile(r"\b(?:decodeURIComponent|decodeURI|unescape)\(\s*([\w$]+)\s*\)")


def _ir_near_misses(facts: dict, finding: Finding) -> list[dict]:
    """explain_near_misses on the language-neutral form. Calls to repo functions
    are not followed, so a helper check is never named."""
    flow = finding.flow
    sink_line = flow[-1].line
    funcs = [f for f in facts["funcs"] if f["start"] <= sink_line <= f["end"]]
    if not funcs:
        return []
    func = max(funcs, key=lambda f: (f["start"], -f["end"]))
    var = _ir_sink_var(func, flow)
    if var is None:
        return []
    found, dominating = _ir_dominating(func["body"], sink_line)
    if not found:
        return []
    snippet = flow[-1].snippet
    tainted = _ir_flow_tainted(flow, finding.sink.file)
    ctx_at = functools.partial(
        _ir_ctx,
        func,
        dominating,
        var,
        sink_line,
        finding.cwe,
        facts["lang"],
        lambda call, i, nil, direct, arity=1: None,
        direct=_ir_sink_direct(snippet, var),
        tainted=tainted,
    )
    decoded = any(m.group(1) == var for m in _IR_DECODERS.finditer(snippet))

    def reassigned(line: int, kind: str) -> dict:
        return {
            "line": line,
            "kind": "reassigned-after-guard",
            "reason": (
                f"{kind} guard on '{var}' at line {line} does not hold "
                f"because '{var}' is reassigned before line {sink_line}"
            ),
        }

    out: list[dict] = []
    seen_lines: set[int] = set()
    seen_call_lines: set[int] = set()
    var_root = _ir_root(var)
    for stmt in dominating:
        if stmt.get("kind") == "call_stmt":
            sline = stmt["line"]
            sargs = stmt.get("args") or ()
            if sline not in seen_call_lines and (var in sargs or var_root in sargs):
                seen_call_lines.add(sline)
                out.append(
                    {
                        "line": sline,
                        "kind": "unrecognized-validator",
                        "reason": (
                            f"call to {stmt['name']}() at line {sline} was not "
                            f"proven to guard '{var}'"
                        ),
                    }
                )
            continue
        if stmt.get("kind") != "if":
            continue
        line = stmt["line"]
        test = {"not": stmt["test"]}
        kind = _passes(test, ctx_at(stmt))
        if not stmt["exits"]:
            # A check that would hold, but whose branch goes on to the sink. Not one
            # whose branch replaces the value (a fallback) or may leave on a nested path.
            if (
                kind
                and len(stmt["blocks"]) == 1
                and not any(
                    n == _ir_root(var) and line <= at <= stmt["end"] for n, at, _ in func["stores"]
                )
                and not _ir_may_leave(stmt["blocks"][0])
            ):
                out.append(
                    {
                        "line": line,
                        "kind": "non-exiting-branch",
                        "reason": (
                            f"check on '{var}' at line {line} does not return, throw "
                            f"or exit when it fails, so '{var}' still reaches line {sink_line}"
                        ),
                    }
                )
                seen_lines.add(line)
            continue
        if kind and _ir_reassigned(func, var, stmt["blocks"][0][-1]["end"] - 1, sink_line):
            out.append(reassigned(line, kind))
            seen_lines.add(line)
        elif kind is None:
            miss = _ir_diagnose(test, line, var, sink_line, ctx_at(stmt))
            if miss is None and decoded and _passes(test, ctx_at(stmt, direct=True)):
                miss = {
                    "line": line,
                    "kind": "decoded-at-sink",
                    "reason": (
                        f"containment guard on '{var}' at line {line} is bypassed "
                        f"because the sink decodes '{var}' at line {sink_line}"
                    ),
                }
            if miss is not None:
                out.append(miss)
                seen_lines.add(line)
    for stmt in _ir_enclosing_ifs(func["body"], sink_line):
        if stmt["line"] in seen_lines:
            continue
        kind = _passes(stmt["test"], ctx_at(stmt))
        if kind and _ir_reassigned(func, var, stmt["line"] - 1, sink_line):
            out.append(reassigned(stmt["line"], kind))
        elif kind is None:
            miss = _ir_diagnose(stmt["test"], stmt["line"], var, sink_line, ctx_at(stmt))
            if miss is not None:
                out.append(miss)
    return sorted(out, key=lambda d: d["line"])


def _ir_may_leave(block: list[dict]) -> bool:
    """Some statement in `block`, at any depth, returns or ends a branch that exits."""
    stack = list(block)
    while stack:
        stmt = stack.pop()
        if stmt.get("kind") == "return" or stmt.get("exits"):
            return True
        for sub in stmt.get("blocks", ()):
            stack += sub
    return False


def _ir_leaves(test: dict | None):
    """Every leaf of a test, under any not, and or or."""
    stack = [test]
    while stack:
        node = stack.pop()
        if not node:
            continue
        if "not" in node:
            stack.append(node["not"])
        elif "and" in node or "or" in node:
            stack += node.get("and") or node.get("or") or []
        else:
            yield node


def _ir_diagnose(test: dict, line: int, var: str, sink_line: int, ctx: "_IrCtx") -> dict | None:
    """_diagnose_test on the neutral form: why `test`, which holds when the value
    passed, failed _passes."""
    leaf, negated = test, False
    while leaf and "not" in leaf:
        leaf, negated = leaf["not"], not negated
    subject = (leaf or {}).get("s")
    if not negated and _ir_tested(subject, ctx) and not subject.get("host"):
        prefix = leaf.get("prefix")
        if prefix is not None and ctx.cwe == "CWE-22" and not prefix["sep"]:
            return {
                "line": line,
                "kind": "prefix-missing-separator",
                "reason": (
                    f"startsWith check on '{var}' at line {line} lacks a trailing path "
                    "separator ('/' or path.sep) or constant base, allowing sibling-prefix bypass"
                ),
            }
        if prefix is not None and ctx.cwe == "CWE-918":
            return {
                "line": line,
                "kind": "prefix-missing-separator",
                "reason": (
                    f"URL prefix check on '{var}' at line {line} lacks a trailing '/' "
                    "after the host, allowing host-suffix bypass"
                ),
            }
        if "regex" in leaf:
            return {
                "line": line,
                "kind": "unanchored-regex",
                "reason": (
                    f"regex check on '{var}' at line {line} is not anchored to the full "
                    "string (^...$ without the m flag or top-level alternation, \\A...\\z in Go)"
                ),
            }
    if ctx.cwe == "CWE-918":
        leaves = list(_ir_leaves(test))
        if any("scheme" in t and _ir_tested(t["scheme"], ctx) for t in leaves) and not any(
            (t.get("s") or {}).get("host") for t in leaves
        ):
            return {
                "line": line,
                "kind": "url-scheme-only",
                "reason": (
                    f"URL check on '{var}' at line {line} restricts the scheme but not the "
                    "host, so any host is still reachable"
                ),
            }
    return None


# Calls that name the same file as their one argument, at a TypeScript, JavaScript or
# Go sink: the sink still reads the checked value (_ir_sink_direct).
_IR_SAME_FILE = re.compile(
    r"(?:filepath\.(?:Clean|Abs|EvalSymlinks)|path\.(?:Clean|resolve|normalize)"
    r"|fs\.realpathSync|path\.posix\.(?:resolve|normalize))\(\s*([\w$]+)\s*\)"
)
_IR_SAME_FILE_JVM = re.compile(
    r"(?:(?:new\s+)?(?:java\.io\.)?File|Paths\.get|Path\.of)\(\s*([\w$]+)\s*\)"
    r"|([\w$]+)\.(?:toFile|toPath|toString|normalize|toAbsolutePath|toRealPath"
    r"|getCanonicalPath|getCanonicalFile)\(\s*\)"
    r"|([\w$]+)\.(?:canonicalPath|canonicalFile)"
)


def _ir_sink_direct(snippet: str, var: str) -> bool:
    """Whether the sink expression is var itself, or var in one call that names the
    same file. A containment check on var covers nothing else: path.join(BASE, var)
    escapes BASE for var = "../../etc/passwd" with a working directory inside it."""
    text = snippet.strip()
    if text == var:
        return True
    m = _IR_SAME_FILE.fullmatch(text)
    if m is not None and m.group(1) == var:
        return True
    mj = _IR_SAME_FILE_JVM.fullmatch(text)
    return mj is not None and any(g == var for g in mj.groups())


def _ir_nosql_value_direct(snippet: str) -> bool:
    """True when a CWE-943 sink snippet is a plain object filter literal (`{ email }`,
    `{ user: payload.sub }`) with no calls (e.g. JSON.parse), no computed keys (`[k]`),
    and no `$where` operator, so a runtime string value cannot become an operator."""
    text = snippet.strip()
    return (
        text.startswith("{")
        and text.endswith("}")
        and "(" not in text
        and "[" not in text
        and "$where" not in text
        and "..." not in text
        and "\\" not in text
    )


def _ir_sink_var(
    func: dict, flow: list[FlowStep], *, allow_other_params: bool = False
) -> str | None:
    """_sink_var without a parser for the snippet: every identifier in it that is
    not a property name (after a single `.`) and is a local of the function.
    Identifiers inside string literals are counted too, which can only keep a
    finding."""
    sink = flow[-1]
    text = sink.snippet
    local = set(func["locals"])
    in_sink = set()
    for m in _IDENT.finditer(text):
        i = m.start()
        if text[i - 1 : i] == "." and text[max(0, i - 3) : i] != "...":
            continue
        if m.group() in local:
            in_sink.add(m.group())
    if len(in_sink) != 1:
        if not allow_other_params or not in_sink:
            return None
        flow_names = {s.snippet for s in flow[:-1] if s.file == sink.file}
        in_flow = in_sink & flow_names
        if len(in_flow) != 1:
            return None
        params = {p for p in (func.get("params") or ()) if p is not None}
        stored = {s[0] for s in func.get("stores", ())}
        others = in_sink - in_flow
        if not all(name in params and name not in stored for name in others):
            return None
        var = next(iter(in_flow))
    else:
        var = in_sink.pop()
    # A struct or object read only as one field (`req.ID`) is that field: a check on
    # req.ID then covers the sink, and one on another field does not.
    fields = set()
    for m in _IDENT.finditer(text):
        i = m.start()
        if m.group() != var or (text[i - 1 : i] == "." and text[max(0, i - 3) : i] != "..."):
            continue
        field = _IR_FIELD.match(text, m.end())
        fields.add(field.group(1) if field else None)
    candidate = f"{var}.{fields.pop()}" if len(fields) == 1 and None not in fields else var
    on_flow = any(
        step.file == sink.file
        and (step.snippet == var or (candidate != var and step.snippet == candidate))
        for step in flow[:-1]
    )
    if not (on_flow or text.strip() in (var, candidate) or _ir_sink_direct(text, candidate)):
        return None
    return candidate


# `.name` after a variable, not a method call (`req.Validate()` uses all of req).
_IR_FIELD = re.compile(r"\s*\.\s*([A-Za-z_$][\w$]*)(?![\w$]*\s*\()")


def _ir_root(name: str) -> str:
    """The variable a name (_ir_sink_var's `req.ID`) is stored through: a store to
    req changes req.ID."""
    return name.split(".", 1)[0]


def _ir_dominating(block: list[dict], sink_line: int) -> tuple[bool, list[dict]]:
    """_dominating on the neutral form: a statement's blocks are its branches."""
    before: list[dict] = []
    for stmt in block:
        if not stmt["line"] <= sink_line <= stmt["end"]:
            before.append(stmt)
            continue
        # A branch holding the sink's line; none when two do, since a line shared
        # by two branches does not say which one the sink is in.
        holding = []
        for sub in stmt.get("blocks", ()):
            found, inner = _ir_dominating(sub, sink_line)
            if found:
                holding.append(inner)
        return True, before + (holding[0] if len(holding) == 1 else [])
    return False, []


def _ir_enclosing_ifs(block: list[dict], sink_line: int) -> list[dict]:
    """_enclosing_ifs on the neutral form. A line shared by two branches does not
    say which one the sink is in, so it ends the walk."""
    for stmt in block:
        if not stmt["line"] <= sink_line <= stmt["end"]:
            continue
        blocks = stmt.get("blocks", [])
        holding = [b for b in blocks if b and b[0]["line"] <= sink_line <= b[-1]["end"]]
        if len(holding) != 1:
            return []
        inner = _ir_enclosing_ifs(holding[0], sink_line)
        if stmt.get("kind") == "if":
            return [stmt, *inner] if holding[0] is blocks[0] else inner
        return inner
    return []


def _ir_reassigned(func: dict, name: str, after: int, until: int) -> bool:
    """_reassigned on the neutral form. A store inside a closure counts wherever
    it is, since the closure may run between the check and the sink, and so does
    one on the sink's own line (`x = y; fetch(x)`)."""
    if "by_name" not in func:
        func["by_name"] = {}
        for n, line, nested in func["stores"]:
            func["by_name"].setdefault(n, []).append((line, nested))
    stores = func["by_name"].get(_ir_root(name))
    if not stores:
        return False
    end = until
    for start, stop in func["loops"]:
        if after < start <= until <= stop:
            end = max(end, stop)
    return any(nested or after < line <= end for line, nested in stores)


def _ir_close_tainted(seeds: set[str] | frozenset[str], assigns: list[dict]) -> set[str]:
    tainted = set(seeds)
    changed = True
    while changed:
        changed = False
        for a in assigns:
            if set(a.get("reads") or ()) & tainted:
                for t in a["targets"]:
                    if t not in tainted:
                        tainted.add(t)
                        changed = True
    return tainted


class _IrCtx:
    """What a test at `line` may assume: the tainted names (the variable and its
    one-hop copies), the ones holding a `..`-collapsed path, the URL objects
    parsed from them, and the assignments on the path before the test. A host
    check on a URL object covers the string it was parsed from, never the object
    itself, which a call it is handed may change without a store. `helper` judges
    a call to a repo function (_ir_check); it is None inside a helper."""

    def __init__(
        self,
        func: dict,
        var: str,
        line: int,
        sink_line: int,
        cwe: str,
        lang: str,
        assigns,
        helper,
        seed_tainted: frozenset[str] = frozenset(),
        used_bases: set[str] | None = None,
    ):
        self.func, self.line, self.sink_line = func, line, sink_line
        self.cwe, self.lang, self.assigns = cwe, lang, assigns
        self.helper = helper
        self.direct = True  # the sink reads var itself (_ir_guard)
        self.used_bases = used_bases
        self.names = {var}
        for a in assigns:
            target, value = a["targets"][0], a["value"] or {}
            if value.get("copy") == var and self.fresh(target, a) and self.fresh(var, a):
                self.names.add(target)
        if helper is None:
            # Inside a helper: `full := filepath.Clean(p)`, stored once, is p checked.
            for a in assigns:
                target, value = a["targets"][0], a["value"] or {}
                stores = [n for n, _, _ in func["stores"] if n == target]
                if value.get("collapse") and value.get("of") in self.names and len(stores) == 1:
                    self.names.add(target)
        all_assigns = _ir_all_assigns(func["body"], sink_line)
        self.tainted = _ir_close_tainted(self.names | seed_tainted, all_assigns)
        self.reads_of: dict[str, set[str]] = {}
        self.bare_roots: set[str] = set()
        for a in all_assigns:
            direct_reads = set(a.get("reads") or ())
            val = a["value"] or {}
            for t in a["targets"]:
                self.reads_of.setdefault(t, set()).update(direct_reads)
                if val.get("bare_root"):
                    self.bare_roots.add(t)
        changed = True
        while changed:
            changed = False
            for rs in self.reads_of.values():
                extra = set()
                for r in rs:
                    extra |= self.reads_of.get(r, set())
                if extra - rs:
                    rs |= extra
                    changed = True
            for a in all_assigns:
                val = a["value"] or {}
                if val.get("copy") in self.bare_roots:
                    for t in a["targets"]:
                        if t not in self.bare_roots:
                            self.bare_roots.add(t)
                            changed = True
        self.collapsed = set()
        self.urls = set()
        self.rels: dict[str, dict] = {}
        self.abs_bases: dict[str, frozenset[str]] = {}
        self.abs_prefixes: dict[str, tuple[str | None, str | None, frozenset[str]]] = {}
        for a in assigns:
            target, value = a["targets"][0], a["value"] or {}
            trans_reads = set(self.reads_of.get(target, ()))
            if value.get("collapse") and target in self.names and self.fresh(target, a):
                self.collapsed.add(target)
            if (
                value.get("abs")
                and target not in self.tainted
                and target not in self.bare_roots
                and not (trans_reads & (self.tainted | self.bare_roots))
                and self.fresh(target, a)
            ):
                self.abs_bases[target] = frozenset(trans_reads)
            bsep = value.get("base_sep")
            if bsep is not None and target not in self.tainted and self.fresh(target, a):
                base_name = bsep.get("base")
                base_reads = set(bsep.get("reads") or ())
                for r in list(base_reads):
                    base_reads |= self.reads_of.get(r, set())
                if bsep.get("abs"):
                    if not (base_reads & (self.tainted | self.bare_roots)):
                        full = frozenset(base_reads | trans_reads)
                        self.abs_prefixes[target] = (None, bsep.get("expr"), full)
                elif base_name in self.abs_bases and not (
                    base_reads & (self.tainted | self.bare_roots)
                ):
                    full = frozenset(self.abs_bases[base_name] | base_reads)
                    self.abs_prefixes[target] = (base_name, None, full)
            rel = value.get("rel")
            if rel is not None:
                bre = set(rel.get("base_reads") or ())
                expanded = set(bre)
                for r in bre:
                    expanded |= self.reads_of.get(r, set())
                if (
                    rel["target"] in self.names
                    and not rel.get("base_root")
                    and not (expanded & (self.tainted | self.bare_roots))
                    and self.fresh(target, a)
                    and self.fresh(rel["target"], a)
                ):
                    self.rels[target] = {**rel, "base_reads": frozenset(expanded)}
            source = value.get("url")
            if source in self.names and self.fresh(target, a) and self.fresh(source, a):
                self.urls.add(target)
            elif (
                source is not None
                and source in self.tainted
                and self.lang in ("java", "kotlin")
                and target in self.names
                and self.fresh(target, a)
            ):
                # java.net.URI hosts are immutable after construction.
                self.urls.add(target)

    def fresh(self, name: str, assign: dict) -> bool:
        """`name` is not stored to after `assign` and before the sink."""
        return not _ir_reassigned(self.func, name, assign["line"], self.sink_line)


def _ir_facts(test: dict | None, holds: bool) -> list[tuple[dict, bool]]:
    if not test:
        return []
    if "not" in test:
        return _ir_facts(test["not"], not holds)
    if "and" in test and holds:
        return [f for part in test["and"] for f in _ir_facts(part, True)]
    if "or" in test and not holds:
        return [f for part in test["or"] for f in _ir_facts(part, False)]
    return [(test, holds)]


def _ir_no_leading_dash(test: dict | None, ctx: _IrCtx, negated: bool) -> bool:
    """Exiting on `test` proves the tainted value does not start with "-".
    Rejects "--" checks because single-dash flags remain allowed."""
    for leaf, holds in _ir_facts(test, not negated):
        if holds:
            continue
        subj = leaf.get("s")
        if (
            _ir_tested(subj, ctx)
            and not subj.get("collapsed")
            and "prefix" in leaf
            and leaf["prefix"].get("value") == "-"
        ):
            return True
    return False


def _ir_relative_containment(test: dict | None, ctx: _IrCtx, negated: bool) -> bool:
    """True when `test` (false if `negated`) proves a fresh path.relative(base, target)
    is neither absolute nor climbing with '..'."""
    if ctx.cwe != "CWE-22" or not ctx.direct or not ctx.rels:
        return False
    facts = _ir_facts(test, not negated)
    no_abs: dict[str, set[str]] = {}
    no_dotdot: set[str] = set()
    no_eq_dotdot: set[str] = set()
    no_dotdot_sep: dict[str, set[tuple[str, bool]]] = {}
    for leaf, holds in facts:
        if holds:
            continue
        if "is_abs" in leaf:
            no_abs.setdefault(leaf["is_abs"], set()).add(leaf.get("flavor", "default"))
            continue
        subj = leaf.get("s")
        if not subj or subj.get("host") or subj["name"] not in ctx.rels:
            continue
        rname = subj["name"]
        if "prefix" in leaf:
            pref = leaf["prefix"]
            val = pref.get("value") or ""
            if val == "..":
                no_dotdot.add(rname)
            elif pref.get("sep") and val in ("../", "..\\"):
                no_dotdot_sep.setdefault(rname, set()).add((val, bool(pref.get("uses_sep"))))
        elif leaf.get("eq") == "..":
            no_eq_dotdot.add(rname)
    for rname, rel in ctx.rels.items():
        flavor = rel.get("flavor", "default")
        if flavor not in no_abs.get(rname, ()):
            continue
        seps = no_dotdot_sep.get(rname, set())
        sep_ok = (
            (flavor == "posix" and any(v == "../" for v, _ in seps))
            or (flavor == "win32" and any(v == "..\\" for v, _ in seps))
            or (flavor == "default" and any(v == "../" and uses for v, uses in seps))
        )
        if rname in no_dotdot or (rname in no_eq_dotdot and sep_ok):
            if ctx.used_bases is not None:
                ctx.used_bases.update(rel.get("base_reads") or ())
            return True
    return False


def _ir_expand_reads(reads: set[str], ctx: _IrCtx) -> frozenset[str]:
    out = set(reads)
    for r in reads:
        out |= ctx.reads_of.get(r, set())
    return frozenset(out)


def _ir_abs_prefix_info(
    prefix: dict, ctx: _IrCtx
) -> tuple[str | None, str | None, frozenset[str]] | None:
    """(base_var_or_none, expr_or_none, transitive_reads) when `prefix` is an untainted
    absolute base + separator, else None."""
    ref = prefix.get("base_ref")
    if not ref:
        return None
    if "var" in ref:
        return ctx.abs_prefixes.get(ref["var"])
    reads = _ir_expand_reads(set(ref.get("reads") or ()), ctx)
    if reads & (ctx.tainted | ctx.bare_roots):
        return None
    if ref.get("abs"):
        return None, ref.get("expr"), reads
    base_name = ref.get("base")
    if base_name in ctx.abs_bases:
        return base_name, None, frozenset(ctx.abs_bases[base_name] | reads)
    return None


def _ir_abs_prefix(prefix: dict, ctx: _IrCtx) -> bool:
    info = _ir_abs_prefix_info(prefix, ctx)
    if info is None:
        return False
    if ctx.used_bases is not None:
        ctx.used_bases.update(info[2])
    return True


def _ir_abs_base_info(
    leaf: dict, ctx: _IrCtx
) -> tuple[str | None, str | None, frozenset[str]] | None:
    if not ctx.direct or ctx.cwe != "CWE-22":
        return None
    if "eq_vars" in leaf:
        a, b = leaf["eq_vars"]
        if a in ctx.names and b in ctx.abs_bases:
            return b, None, ctx.abs_bases[b]
        if b in ctx.names and a in ctx.abs_bases:
            return a, None, ctx.abs_bases[a]
        return None
    eq_base = leaf.get("eq_base")
    if not eq_base:
        return None
    subj = leaf.get("s")
    if not _ir_tested(subj, ctx) or subj.get("host"):
        return None
    reads = _ir_expand_reads(set(eq_base.get("reads") or ()), ctx)
    if eq_base.get("abs") and eq_base.get("expr") and not (reads & (ctx.tainted | ctx.bare_roots)):
        return None, eq_base["expr"], reads
    return None


def _unwrap_not(node: dict | None, negated: bool) -> tuple[dict | None, bool]:
    while node and "not" in node:
        node, negated = node["not"], not negated
    return node, negated


def _ir_base_key(info: tuple[str | None, str | None, frozenset[str]]) -> tuple | None:
    if info[0] is not None:
        return ("var", info[0])
    if info[1]:
        return ("expr", info[1])
    return None


def _ir_disjunction_prefix(parts: list[dict], kinds: list[str | None], ctx: _IrCtx, negated: bool):
    if ctx.cwe != "CWE-22" or not any(k == "prefix" for k in kinds):
        return False
    pref_keys: set[tuple] = set()
    for p, k in zip(parts, kinds, strict=True):
        if k == "prefix":
            leaf, leaf_neg = _unwrap_not(p, negated)
            if not leaf_neg and leaf and "prefix" in leaf:
                info = _ir_abs_prefix_info(leaf["prefix"], ctx)
                key = _ir_base_key(info) if info is not None else None
                if key is not None:
                    pref_keys.add(key)
    for p, k in zip(parts, kinds, strict=True):
        if k:
            continue
        leaf, leaf_neg = _unwrap_not(p, negated)
        if leaf_neg or not leaf:
            return False
        info = _ir_abs_base_info(leaf, ctx)
        key = _ir_base_key(info) if info is not None else None
        if info is None or key is None or key not in pref_keys:
            return False
        if ctx.used_bases is not None:
            ctx.used_bases.update(info[2])
    return True


def _regex_rejects_traversal(pattern: str, flags: str) -> bool:
    """True when an unanchored regex without stateful flags (`g`/`y`) rejects
    every string containing `/`, `\\`, or `..`."""
    if "g" in flags or "y" in flags or not pattern:
        return False
    branches: list[str] = []
    cur: list[str] = []
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                return False
            nxt = pattern[i + 1]
            if not in_class and nxt in ("A", "z", "Z", "b", "B"):
                return False
            cur.append(ch)
            cur.append(nxt)
            i += 2
            continue
        if in_class:
            cur.append(ch)
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            cur.append(ch)
            i += 1
            continue
        if ch in ("(", ")", "^", "$", "*", "+", "?", "{"):
            return False
        if ch == "|":
            branches.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if in_class:
        return False
    branches.append("".join(cur))

    covered: set[str] = set()
    for br in branches:
        if br in ("/", r"\/"):
            covered.add("/")
        elif br == r"\\":
            covered.add("\\")
        elif br in (r"\.\.", "[.][.]"):
            covered.add("..")
        elif br.startswith("[") and br.endswith("]") and not br.startswith("[^"):
            inner = br[1:-1]
            j = 0
            while j < len(inner):
                if inner[j] == "\\" and j + 1 < len(inner):
                    esc = inner[j + 1]
                    if esc == "/":
                        covered.add("/")
                    elif esc == "\\":
                        covered.add("\\")
                    j += 2
                else:
                    if inner[j] == "/":
                        covered.add("/")
                    j += 1
    return {"/", "\\", ".."} <= covered


def _ir_no_separators(test: dict | None, ctx: _IrCtx, negated: bool) -> bool:
    """Exiting on a Go, Java, Kotlin or TypeScript check leaves "/", "\\\\" and
    ".." out of x (or rejects exact ".." along with both separators), proving a
    single filename that cannot climb out of a base directory on POSIX or Windows."""
    if ctx.lang not in ("go", "java", "kotlin", "typescript") or ctx.cwe != "CWE-22":
        return False
    blocked: dict[str, set[str]] = {}
    eq_dotdot: set[str] = set()
    for leaf, holds in _ir_facts(test, not negated):
        if holds:
            continue
        subj = leaf.get("s")
        if not _ir_tested(subj, ctx) or subj.get("host") or subj.get("collapsed"):
            continue
        if "regex" in leaf and _regex_rejects_traversal(leaf["regex"], leaf.get("flags", "")):
            return True
        name = subj["name"]
        if "contains" in leaf:
            val = leaf["contains"].get("value") or ""
            if leaf["contains"].get("any"):
                blocked.setdefault(name, set()).update(c for c in val if c in ("/", "\\"))
            elif val in ("/", "\\", ".."):
                blocked.setdefault(name, set()).add(val)
        elif leaf.get("eq") == "..":
            eq_dotdot.add(name)
    for name, seen in blocked.items():
        if seen >= {"/", "\\", ".."}:
            return True
        if name in eq_dotdot and seen >= {"/", "\\"}:
            return True
    return False


def _passes(test: dict | None, ctx: _IrCtx, negated: bool = False) -> str | None:
    """The kind of closed check that `test` being true (false when negated)
    proves the tainted value passed, or None. A conjunction proves what any of
    its parts proves; a disjunction proves a check only when each of its parts does
    (`!p.startsWith(BASE + sep) && p !== BASE` failing leaves p under BASE or BASE)."""
    if not test:
        return None
    if _ir_relative_containment(test, ctx, negated):
        return "relative"
    if _ir_no_separators(test, ctx, negated):
        return "separator"
    if ctx.cwe == "CWE-88" and _ir_no_leading_dash(test, ctx, negated):
        return "no-dash"
    if "not" in test:
        return _passes(test["not"], ctx, not negated)
    for op, conjunction in (("and", True), ("or", False)):
        if op in test:
            parts = test[op]
            kinds = [_passes(part, ctx, negated) for part in parts]
            if conjunction != negated:
                return next((k for k in kinds if k), None)
            if kinds and all(kinds):
                return kinds[0]
            if _ir_disjunction_prefix(parts, kinds, ctx, negated):
                return "prefix"
            return None
    return None if negated else _ir_leaf(test, ctx)


def _ir_leaf(test: dict, ctx: _IrCtx) -> str | None:
    if "var" in test:
        return _ir_var(test, ctx)
    if "call" in test:
        return _ir_call(test, ctx)
    subject = test.get("s")
    if not _ir_tested(subject, ctx):
        return None
    host = subject.get("host")
    if "member" in test:
        return None if test.get("eq") in ("", "..") else "membership"
    if "regex" in test:
        return "regex" if _ir_anchored(test["regex"], test["flags"], ctx.lang) else None
    if host:
        return None
    if "prefix" in test:
        if not ctx.direct and ctx.cwe == "CWE-22":
            return None  # a containment check covers only the path it checked
        prefix = test["prefix"]
        if ctx.cwe == "CWE-22":
            collapsed = subject.get("collapsed") or subject["name"] in ctx.collapsed
            # A prefix that is only a separator ("/", path.sep) admits every
            # absolute path.
            base = prefix["value"] is None or prefix["value"].strip("/\\")
            if collapsed and ((prefix["sep"] and base) or _ir_abs_prefix(prefix, ctx)):
                return "prefix"
            return None
        if ctx.cwe == "CWE-918":
            return "prefix" if _URL_PREFIX.match(prefix["value"] or "") else None
        return None
    # fs.readFile(3) reads file descriptor 3, so a number is no path guard in
    # TypeScript; Go's strconv.Atoi check leaves a digit string, which is.
    # For CWE-88, negative integers start with "-" and can act as CLI flags.
    if "type" in test and ctx.cwe not in ("CWE-918", "CWE-88"):
        return "type" if ctx.cwe != "CWE-22" or ctx.lang == "go" else None
    if "string_type" in test:
        return "type" if ctx.cwe == "CWE-943" and ctx.direct else None
    return None


def _ir_tested(subject: dict | None, ctx: _IrCtx) -> bool:
    """The subject is the tainted value, or for SSRF only, the host of it: `new
    URL(x).host`, or `u.hostname` for a u parsed from x."""
    if not subject:
        return False
    host = subject.get("host")
    if host:
        if ctx.cwe != "CWE-918":
            return False
        return subject["name"] in (ctx.names if host == "direct" else ctx.urls)
    return subject["name"] in ctx.names


def _ir_call(test: dict, ctx: _IrCtx) -> str | None:
    """A call to a repo function handed the tainted value, which returns true
    (nil, for Go's `err == nil`) only when it passed a check: _Foreign.helper."""
    if ctx.helper is None:
        return None
    call = test["call"]
    args = call["args"]
    arg_reads = call.get("arg_reads")
    arg_roots = call.get("arg_roots")
    for i, arg in enumerate(args):
        if not _ir_tested(arg, ctx):
            continue
        res = ctx.helper(call, i, test.get("nil", False), ctx.direct, test.get("arity", 1))
        if not res:
            continue
        _, base_params = res
        bad = False
        for bi in base_params:
            if bi >= len(args):
                bad = True
                break
            if arg_roots is not None and bi < len(arg_roots) and arg_roots[bi]:
                bad = True
                break
            if arg_reads is not None and bi < len(arg_reads):
                if set(arg_reads[bi]) & (ctx.tainted | ctx.bare_roots):
                    bad = True
                    break
            elif args[bi] is None or _ir_root(args[bi]["name"]) in (ctx.tainted | ctx.bare_roots):
                bad = True
                break
        if bad:
            continue
        return "helper"
    return None


def _ir_var(test: dict, ctx: _IrCtx) -> str | None:
    """A boolean name, or Go's `err == nil`: the test its last assignment on the
    path recorded, when neither the name nor the values that test checked were
    stored to since."""
    name = test["var"]
    last = None
    for a in ctx.assigns:
        if name in a["targets"]:
            last = a
    if last is None:
        return None
    value = last["value"] or {}
    if "call" in value:
        # Go's `err := check(x)` or `_, _, err := check(x)`: the test says whether
        # the call's error slot returned nil.
        if value.get("nil_only") and not test["nil"]:
            return None
        call = {"call": value["call"], "nil": test["nil"], "arity": value.get("arity", 1)}
        value = {"slot": value["slot"], "nil": test["nil"], "test": call}
    if "test" not in value or last["targets"].index(name) != value["slot"]:
        return None
    if value["nil"] != test["nil"]:
        return None
    if _ir_reassigned(ctx.func, name, last["line"], ctx.line):
        return None
    if any(not ctx.fresh(n, last) for n in _ir_subjects(value["test"])):
        return None
    return _passes(value["test"], ctx)


def _ir_subjects(test: dict | None) -> set[str]:
    if not test:
        return set()
    if "not" in test:
        return _ir_subjects(test["not"])
    parts = test.get("and") or test.get("or")
    if parts:
        return set().union(*(_ir_subjects(p) for p in parts))
    if "call" in test:
        out = {a["name"] for a in test["call"]["args"] if a}
        for reads in test["call"].get("arg_reads") or ():
            out.update(reads)
        return out
    out: set[str] = set()
    if test.get("s"):
        out.add(test["s"]["name"])
    if "is_abs" in test:
        out.add(test["is_abs"])
    if "eq_vars" in test:
        out.update(test["eq_vars"])
    if "eq_base" in test:
        out.update(test["eq_base"].get("reads") or ())
    ref = (test.get("prefix") or {}).get("base_ref")
    if ref:
        if "var" in ref:
            out.add(ref["var"])
        if ref.get("base"):
            out.add(ref["base"])
        out.update(ref.get("reads") or ())
    return out


def _ir_anchored(pattern: str, flags: str, lang: str) -> bool:
    """The pattern must match the whole value. In JavaScript ^ and $ anchor the
    input unless the m flag is set, and \\Z is a literal Z. In Go (RE2) $ is the
    end of the text unless (?m) is set anywhere; \\A and \\z always anchor. In
    Java and Kotlin, .matches() always anchors the whole string (marked "full")."""
    if _top_level_alternation(pattern):
        return False
    if lang in ("java", "kotlin"):
        if "full" in flags and "m" not in flags:
            return not re.search(r"\(\?[a-zA-Z-]*m", pattern)
        return pattern.startswith("\\A") and _ends_unescaped(pattern, "\\z")
    if lang == "go":
        weak_ok = not re.search(r"\(\?[a-zA-Z-]*m", pattern)
        end = _ends_unescaped(pattern, "\\z") or (weak_ok and _ends_unescaped(pattern, "$"))
        start = pattern.startswith("\\A") or (weak_ok and pattern.startswith("^"))
        return end and start
    return "m" not in flags and pattern.startswith("^") and _ends_unescaped(pattern, "$")


# Go, on tree-sitter-go.

_GO_FUNCS = ("function_declaration", "method_declaration", "func_literal")
_GO_EXIT_CALLS = frozenset(
    {("os", "Exit")}
    | {("log", f"{verb}{tail}") for verb in ("Fatal", "Panic") for tail in ("", "f", "ln")}
)
_GO_NUMBER_PARSERS = frozenset(
    {("strconv", "Atoi"), ("strconv", "ParseInt"), ("strconv", "ParseUint")}
)
# filepath.Join and path.Join call Clean; Abs and EvalSymlinks return a cleaned path.
_GO_COLLAPSERS = frozenset(
    {("filepath", "Clean"), ("path", "Clean"), ("filepath", "Join"), ("path", "Join")}
)
_GO_COLLAPSERS_ERR = frozenset({("filepath", "Abs"), ("filepath", "EvalSymlinks")})
# Calls that never return a nil error.
_GO_ERRORS = frozenset({("errors", "New"), ("fmt", "Errorf")})
_GO_SEPARATORS = frozenset({"os.PathSeparator", "filepath.Separator"})
_GO_CASES = ("expression_case", "default_case", "type_case", "communication_case")
# How a constant collection may be used: read by key, searched, measured, ranged.
_GO_COLL_READERS = frozenset({("slices", "Contains"), ("slices", "Index"), (None, "len")})


def _go_parse(path: Path, root: Path):
    """The file's syntax tree, or None when it does not parse, is not a file to read
    (opengrep.read_source), or tree-sitter-go is not installed."""
    try:
        import tree_sitter_go
        from tree_sitter import Language, Parser
    except ImportError:
        return None
    source = opengrep.read_source(path, root)
    if source is None:
        return None
    tree = Parser(Language(tree_sitter_go.language())).parse(source).root_node
    return None if tree.has_error else tree


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _gtext(node) -> str:
    return node.text.decode("utf-8", "replace")


def _named(node) -> list:
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


def _go_qual(call) -> tuple[str | None, str] | None:
    """("strings", "HasPrefix") for strings.HasPrefix(...), (None, "len") for len(...)."""
    fn = call.child_by_field_name("function")
    if fn is None:
        return None
    if fn.type == "identifier":
        return None, _gtext(fn)
    if fn.type == "selector_expression":
        operand = fn.child_by_field_name("operand")
        if operand.type == "identifier":
            return _gtext(operand), _gtext(fn.child_by_field_name("field"))
    return None


def _go_args(call) -> list:
    return _named(call.child_by_field_name("arguments"))


# Calls that fill what their pointer argument points to before they return and keep
# no copy of the pointer: encoding/json, xml, yaml and gob Decode and Unmarshal,
# database/sql Scan, and the request binders of gin, echo and fiber.
_GO_DECODES_INTO = frozenset(
    {"Decode", "Unmarshal", "Scan", "Bind", "BindJSON", "BindQuery", "BindUri", "BindHeader"}
    | {"ShouldBind", "ShouldBindJSON", "ShouldBindQuery", "ShouldBindUri", "ShouldBindHeader"}
    | {"BindWith", "ShouldBindWith", "BodyParser", "QueryParser", "ParamsParser"}
)


def _go_decodes_into(amp) -> bool:
    """`&x` is an argument, as it is, of a call in _GO_DECODES_INTO."""
    args = amp.parent
    call = args.parent if args is not None and args.type == "argument_list" else None
    if call is None or call.type != "call_expression":
        return False
    fn = call.child_by_field_name("function")
    name = fn.child_by_field_name("field") if fn.type == "selector_expression" else fn
    return name is not None and _gtext(name) in _GO_DECODES_INTO


def _go_root(node) -> str | None:
    """The name an assignment target writes: x for x, x.f, x[i], *x."""
    while node is not None and node.type in (
        "selector_expression",
        "index_expression",
        "parenthesized_expression",
        "unary_expression",
    ):
        operand = node.child_by_field_name("operand")
        node = operand if operand is not None else (_named(node) or [None])[0]
    return _gtext(node) if node is not None and node.type == "identifier" else None


def _go_str(node) -> str | None:
    """A string literal's value; None for an interpreted string with an escape
    other than \\\\ or \\"."""
    text = _gtext(node)
    if node.type == "raw_string_literal":
        return text[1:-1].replace("\r", "")
    if node.type != "interpreted_string_literal":
        return None
    out, body, i = [], text[1:-1], 0
    while i < len(body):
        if body[i] == "\\":
            if body[i + 1 : i + 2] not in ("\\", '"'):
                return None
            i += 1
        out.append(body[i])
        i += 1
    return "".join(out)


def _go_specs(decl) -> list:
    """The const_spec or var_spec nodes of a declaration, grouped or not."""
    out = []
    for child in _named(decl):
        if child.type in ("const_spec", "var_spec"):
            out.append(child)
        elif child.type == "var_spec_list":
            out += [c for c in _named(child) if c.type == "var_spec"]
    return out


def _go_literal_coll(node) -> bool:
    """A map or slice literal whose keys (map) or elements (slice) are all string
    literals."""
    if node.type != "composite_literal":
        return False
    kind = node.child_by_field_name("type")
    body = node.child_by_field_name("body")
    if kind is None or body is None or kind.type not in ("map_type", "slice_type", "array_type"):
        return False
    for element in _named(body):
        if element.type == "keyed_element":
            element = _named(element)[0]
        literal = _named(element)
        if len(literal) != 1 or _go_str(literal[0]) is None:
            return False
    return True


class _GoFile:
    """The neutral form of a Go file's functions, with the file's constants,
    constant collections and compiled regexes resolved. `siblings` are the other
    files of the package (None for one that did not parse); a package-level var
    is only a constant if none of them writes or hands it out either. An exported
    var never is: any importer may change it."""

    def __init__(self, root, siblings: list):
        self.root = root
        # The root node starts at the file's first token, so its text may not.
        self.source: bytes = root.text
        self.offset: int = root.start_byte
        self.consts: dict[str, str | None] = {}
        self.colls: set[str] = set()
        self.regexes: dict[str, str] = {}
        self.scopes: dict[int, set[str]] = {}
        for decl in _named(root):
            if decl.type not in ("const_declaration", "var_declaration"):
                continue
            for spec in _go_specs(decl):
                names = [_gtext(n) for n in spec.children_by_field_name("name")]
                values = _named(spec.child_by_field_name("value"))
                for i, name in enumerate(names):
                    value = values[i] if len(values) == len(names) else None
                    if decl.type == "const_declaration":
                        self.consts[name] = _go_str(value) if value is not None else None
                    elif value is None or name[:1].isupper():
                        continue
                    elif _go_literal_coll(value):
                        self.colls.add(name)
                    elif value.type == "call_expression":
                        args = _go_args(value)
                        if _go_qual(value) == ("regexp", "MustCompile") and len(args) == 1:
                            pattern = _go_str(args[0])
                            if pattern is not None:
                                self.regexes[name] = pattern
        if any(tree is None for tree in siblings):
            self.colls.clear()
            self.regexes.clear()
        for tree in [root, *(t for t in siblings if t is not None)]:
            self._drop_escaped(tree, tree is root)

    def _drop_escaped(self, tree, own: bool) -> None:
        """A collection or regex used other than by reading it is not a constant:
        written, handed to a call, copied, or declared again (a local of the same
        name hides which one a use means)."""
        for node in _walk(tree):
            if node.type != "identifier":
                continue
            name = _gtext(node)
            if name not in self.colls and name not in self.regexes:
                continue
            if own and self._top(node) is None and node.parent.type == "var_spec":
                continue  # the declaration itself
            parent = node.parent
            if name in self.regexes:
                if parent.type != "selector_expression":
                    del self.regexes[name]
                continue
            if parent.type == "index_expression" and parent.child_by_field_name("operand") == node:
                if not self._written(parent):
                    continue
            elif parent.type == "argument_list" and _go_qual(parent.parent) in _GO_COLL_READERS:
                if _go_args(parent.parent)[0] == node:
                    continue
            elif parent.type == "range_clause" and parent.child_by_field_name("right") == node:
                continue
            self.colls.discard(name)

    @staticmethod
    def _written(node) -> bool:
        parent = node.parent
        if parent.type in ("inc_statement", "dec_statement"):
            return True
        if parent.type == "unary_expression":
            return _gtext(parent.child_by_field_name("operator")) == "&"
        return (
            parent.type == "expression_list"
            and parent.parent.type == "assignment_statement"
            and parent.parent.child_by_field_name("left") == parent
        )

    @staticmethod
    def _top(node):
        """The outermost function around node, or None at file level."""
        top = None
        while node is not None:
            if node.type in _GO_FUNCS:
                top = node
            node = node.parent
        return top

    def scope(self, top) -> set[str]:
        """Every name declared anywhere in the top-level function `top`."""
        if top.id not in self.scopes:
            names = set()
            for node in _walk(top):
                if node.type in ("parameter_declaration", "variadic_parameter_declaration"):
                    names |= {_gtext(n) for n in node.children_by_field_name("name")}
                elif node.type in ("short_var_declaration", "range_clause", "receive_statement"):
                    left = node.child_by_field_name("left")
                    names |= {_gtext(n) for n in _named(left) if n.type == "identifier"}
                elif node.type in ("var_spec", "const_spec"):
                    names |= {_gtext(n) for n in node.children_by_field_name("name")}
                elif node.type == "type_switch_statement":
                    alias = node.child_by_field_name("alias")
                    names |= {_gtext(n) for n in _named(alias) if n.type == "identifier"}
            self.scopes[top.id] = names
        return self.scopes[top.id]

    def facts(self) -> dict:
        funcs = []
        for node in _walk(self.root):
            if node.type in _GO_FUNCS and node.child_by_field_name("body") is not None:
                funcs.append(self._func(node, self.scope(self._top(node))))
        return {"lang": "go", "funcs": funcs}

    def _func(self, fn, scope: set[str]) -> dict:
        stores: list[list] = []
        loops: list[list[int]] = []
        params = set()
        for field in ("receiver", "parameters", "result"):
            for p in _named(fn.child_by_field_name(field)):
                params |= {_gtext(n) for n in p.children_by_field_name("name")}
        positional: list[str | None] = []
        for p in _named(fn.child_by_field_name("parameters")):
            names = [_gtext(n) for n in p.children_by_field_name("name")]
            if p.type == "variadic_parameter_declaration":
                positional.append(None)
            else:
                positional += names or [None]
        body = fn.child_by_field_name("body")
        stack = [(c, False) for c in body.children]
        opaque = False  # a goto can jump past a guard
        returns = 0
        deferred = False
        while stack:
            node, nested = stack.pop()
            line = node.start_point[0] + 1
            kind = node.type
            if kind == "return_statement" and not nested:
                returns += 1
            if kind == "defer_statement" and not nested:
                deferred = True
            if kind == "func_literal":
                for p in _named(node.child_by_field_name("parameters")):
                    stores += [[_gtext(n), line, True] for n in p.children_by_field_name("name")]
                nested = True
            elif kind in ("short_var_declaration", "assignment_statement", "range_clause"):
                left = node.child_by_field_name("left")
                stores += [[r, line, nested] for r in map(_go_root, _named(left)) if r]
            elif kind in ("inc_statement", "dec_statement"):
                stores += [[r, line, nested] for r in map(_go_root, _named(node)) if r]
            elif kind in ("var_spec", "const_spec"):
                stores += [[_gtext(n), line, nested] for n in node.children_by_field_name("name")]
            elif kind == "receive_statement" and node.child_by_field_name("left") is not None:
                left = node.child_by_field_name("left")
                stores += [[r, line, nested] for r in map(_go_root, _named(left)) if r]
            elif kind == "type_switch_statement" and node.child_by_field_name("alias") is not None:
                alias = node.child_by_field_name("alias")
                stores += [[_gtext(n), line, nested] for n in _named(alias)]
            elif kind == "unary_expression" and _gtext(node.child_by_field_name("operator")) == "&":
                # A pointer to x lets any later write through it change x, unless it
                # is handed to a decoder, which fills x before it returns.
                root = _go_root(node.child_by_field_name("operand"))
                if root:
                    stores.append([root, line, nested or not _go_decodes_into(node)])
            elif kind == "for_statement":
                loops.append([line, node.end_point[0] + 1])
            elif kind == "goto_statement":
                opaque = True
            stack += [(c, nested) for c in node.children]
        result = fn.child_by_field_name("result")
        result_count, error_return = 0, False
        if result is not None:
            if result.type != "parameter_list":
                result_count = 1
                error_return = _gtext(result) == "error"
            else:
                decls = [p for p in _named(result) if p.type == "parameter_declaration"]
                result_count = sum(max(1, len(p.children_by_field_name("name"))) for p in decls)
                if decls:
                    last_type = decls[-1].child_by_field_name("type")
                    error_return = last_type is not None and _gtext(last_type) == "error"
        self._result_info = (result_count, error_return)
        return {
            "start": fn.start_point[0] + 1,
            "end": fn.end_point[0] + 1,
            "locals": sorted(params | {s[0] for s in stores}),
            "stores": stores,
            "loops": loops,
            "body": [] if opaque else self._block(body, scope),
            "params": positional,
            "returns": returns,
            "result_count": result_count,
            "error_return": error_return,
            # A deferred call can change a named result after `return false`, or
            # recover from the panic a check exits with and return nil.
            "wrapped": deferred
            or any(
                p.child_by_field_name("name") is not None
                for p in _named(fn.child_by_field_name("result"))
                if p.type == "parameter_declaration"
            ),
        }

    def _statements(self, node) -> list:
        out = []
        for child in _named(node):
            out += self._statements(child) if child.type == "statement_list" else [child]
        return out

    def _block(self, node, scope) -> list[dict]:
        return [self._stmt(s, scope) for s in self._statements(node)]

    def _stmt(self, node, scope) -> dict:
        out: dict = {"line": node.start_point[0] + 1, "end": node.end_point[0] + 1}
        kind = node.type
        if kind == "if_statement":
            then = self._statements(node.child_by_field_name("consequence"))
            blocks = [[self._stmt(s, scope) for s in then]]
            alt = node.child_by_field_name("alternative")
            if alt is not None:
                blocks.append(
                    self._block(alt, scope) if alt.type == "block" else [self._stmt(alt, scope)]
                )
            init = node.child_by_field_name("initializer")
            out.update(
                kind="if",
                test=self._cond(node.child_by_field_name("condition"), scope),
                exits=bool(then) and self._exits(then[-1]),
                blocks=blocks,
                init=self._assigns(init, scope) if init is not None else [],
            )
        elif kind == "for_statement":
            out["blocks"] = [self._block(node.child_by_field_name("body"), scope)]
        elif kind == "block":
            out["blocks"] = [self._block(node, scope)]
        elif kind in ("expression_switch_statement", "type_switch_statement", "select_statement"):
            out["blocks"] = [
                [
                    self._stmt(s, scope)
                    for part in _named(case)
                    if part.type == "statement_list"
                    for s in self._statements(part)
                ]
                for case in _named(node)
                if case.type in _GO_CASES
            ]
        elif kind == "labeled_statement":
            inner = [c for c in _named(node) if c.type != "label_name"]
            out["blocks"] = [[self._stmt(s, scope) for s in inner]]
        elif kind in ("short_var_declaration", "assignment_statement", "var_declaration"):
            out["assigns"] = self._assigns(node, scope)
        elif kind == "return_statement":
            values = [v for e in _named(node) for v in _named(e)]
            result_count, error_return = self._result_info
            ret, test, err_var = "other", None, None
            if len(values) == 1:
                test = self._cond(values[0], scope)
                if values[0].type == "false":
                    ret = "false"
            if values and (
                len(values) == 1
                or (result_count >= 2 and error_return and len(values) == result_count)
            ):
                last = values[-1]
                if last.type == "nil":
                    ret = "nil"
                elif last.type == "call_expression" and _go_qual(last) in _GO_ERRORS:
                    ret = "error"
                elif error_return and len(values) == result_count and last.type == "identifier":
                    err_var = _gtext(last)
            out.update(kind="return", ret=ret, test=test)
            if err_var is not None:
                out["err_var"] = err_var
        return out

    @staticmethod
    def _exits(node) -> bool:
        if node.type in ("return_statement", "continue_statement", "break_statement"):
            return True
        call = _named(node)[0] if node.type == "expression_statement" else None
        if call is None or call.type != "call_expression":
            return False
        return _go_qual(call) in {*_GO_EXIT_CALLS, (None, "panic")}

    def _assigns(self, node, scope) -> list[dict]:
        line = node.start_point[0] + 1
        if node.type == "var_declaration":
            pairs = [
                (
                    [_gtext(n) for n in spec.children_by_field_name("name")],
                    _named(spec.child_by_field_name("value")),
                )
                for spec in _go_specs(node)
            ]
        else:
            if node.type == "assignment_statement":
                if _gtext(node.child_by_field_name("operator")) != "=":
                    return []
            left = [
                _gtext(n) if n.type == "identifier" else ""
                for n in _named(node.child_by_field_name("left"))
            ]
            pairs = [(left, _named(node.child_by_field_name("right")))]
        out = []
        is_decl = node.type in ("short_var_declaration", "var_declaration")
        for targets, values in pairs:
            if len(values) == 1:
                entry = {
                    "line": line,
                    "targets": targets,
                    "value": self._value(values[0], len(targets), scope),
                }
                if is_decl:
                    entry["decl"] = True
                out.append(entry)
            elif len(values) == len(targets):
                for target, value in zip(targets, values, strict=True):
                    entry = {
                        "line": line,
                        "targets": [target],
                        "value": self._value(value, 1, scope),
                    }
                    if is_decl:
                        entry["decl"] = True
                    out.append(entry)
        return out

    def _value(self, node, count: int, scope) -> dict | None:
        if count == 1 and node.type in (
            "interpreted_string_literal",
            "raw_string_literal",
            "int_literal",
            "float_literal",
            "rune_literal",
            "true",
            "false",
        ):
            return {"const": True}
        if count == 1 and node.type == "identifier":
            name = _gtext(node)
            if name in self.consts and name not in scope:
                return {"copy": name, "const": True}
            return {"copy": name}
        if node.type == "call_expression":
            qual, args = _go_qual(node), _go_args(node)
            first = _gtext(args[0]) if args and args[0].type == "identifier" else None
            if qual in _GO_NUMBER_PARSERS and count == 2 and first:
                return {"slot": 1, "nil": True, "test": {"type": True, "s": {"name": first}}}
            if (qual in _GO_COLLAPSERS and count == 1) or (
                qual in _GO_COLLAPSERS_ERR and count == 2
            ):
                # filepath.Join(base, "/etc/passwd") stays under base, so only a
                # collapse of the value alone is the same file as the value.
                one = len(args) == 1 and args[0].type == "identifier"
                return {"collapse": True, "of": _gtext(args[0]) if one else None}
            if qual == ("url", "Parse") and count == 2 and first:
                return {"url": first}
        if node.type == "index_expression" and count == 2:
            if self._coll(node.child_by_field_name("operand"), scope):
                subject = self._subject(node.child_by_field_name("index"))
                return {"slot": 1, "nil": False, "test": {"member": True, "s": subject}}
            return None
        test = self._cond(node, scope) if count == 1 else None
        if test and "call" in test:
            return {"slot": 0, "call": test["call"]}
        if count >= 2 and node.type == "call_expression":
            call = self._call(node)
            if call is not None:
                return {"slot": count - 1, "call": call["call"], "nil_only": True, "arity": count}
        return {"slot": 0, "nil": False, "test": test} if test else None

    def _cond(self, node, scope) -> dict | None:
        if node is None:
            return None
        kind = node.type
        if kind == "parenthesized_expression":
            return self._cond(_named(node)[0], scope)
        if kind == "unary_expression":
            if _gtext(node.child_by_field_name("operator")) != "!":
                return None
            return {"not": self._cond(node.child_by_field_name("operand"), scope)}
        if kind == "identifier":
            return {"var": _gtext(node), "nil": False}
        if kind == "binary_expression":
            op = _gtext(node.child_by_field_name("operator"))
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if op in ("&&", "||"):
                return {
                    "and" if op == "&&" else "or": [
                        self._cond(left, scope),
                        self._cond(right, scope),
                    ]
                }
            if op in ("==", "!=") and right.type == "nil" and left.type == "identifier":
                leaf = {"var": _gtext(left), "nil": True}
                return leaf if op == "==" else {"not": leaf}
            if op in ("==", "!="):
                for a in (left, right):
                    if (
                        a.type == "selector_expression"
                        and a.child_by_field_name("operand").type == "identifier"
                        and _gtext(a.child_by_field_name("field")) == "Scheme"
                    ):
                        operand = _gtext(a.child_by_field_name("operand"))
                        leaf = {"scheme": {"name": operand, "host": "prop"}}
                        return leaf if op == "==" else {"not": leaf}
                for a, b in ((left, right), (right, left)):
                    lit = self._str(b, scope)
                    if lit is not None and a.type in ("identifier", "selector_expression"):
                        subj = self._subject(a)
                        if subj is not None:
                            leaf = {"member": True, "eq": lit, "s": subj}
                            return leaf if op == "==" else {"not": leaf}
            return None
        if kind == "index_expression":
            if self._coll(node.child_by_field_name("operand"), scope):
                return {"member": True, "s": self._subject(node.child_by_field_name("index"))}
            return None
        if kind != "call_expression":
            return None
        qual, args = _go_qual(node), _go_args(node)
        if qual == ("strings", "HasPrefix") and len(args) == 2:
            return {"prefix": self._prefix(args[1], scope), "s": self._subject(args[0])}
        if qual in (("strings", "Contains"), ("strings", "ContainsAny")) and len(args) == 2:
            lit = self._str(args[1], scope)
            subj = self._subject(args[0])
            if lit is not None and subj is not None:
                return {"contains": {"value": lit, "any": qual[1] == "ContainsAny"}, "s": subj}
        if qual == ("slices", "Contains") and len(args) == 2 and self._coll(args[0], scope):
            return {"member": True, "s": self._subject(args[1])}
        fn = node.child_by_field_name("function")
        if (
            fn.type == "selector_expression"
            and _gtext(fn.child_by_field_name("field")) == "MatchString"
            and len(args) == 1
        ):
            pattern = self._pattern(fn.child_by_field_name("operand"), scope)
            if pattern is not None:
                return {"regex": pattern, "flags": "", "s": self._subject(args[0])}
        return self._call(node)

    def _call(self, node) -> dict | None:
        """Any other call, as its callee's name token (line, code-point column, as
        rowan2.resolve_go gives a call edge) and its arguments' subjects."""
        fn = node.child_by_field_name("function")
        token = fn if fn.type == "identifier" else None
        if fn.type == "selector_expression":
            token = fn.child_by_field_name("field")
        args = _go_args(node)
        if token is None or any(a.type == "variadic_argument" for a in args):
            return None
        # Code points from the line's start, as rowan2.resolve_go counts an edge's column.
        start = token.start_byte - self.offset
        line_start = max(0, start - token.start_point[1])
        col = len(self.source[line_start:start].decode("utf-8", "replace"))
        line = token.start_point[0] + 1
        return {"call": {"line": line, "col": col, "args": [self._subject(a) for a in args]}}

    def _pattern(self, node, scope) -> str | None:
        if node.type == "identifier":
            name = _gtext(node)
            return self.regexes.get(name) if name not in scope else None
        if node.type == "call_expression" and _go_qual(node) == ("regexp", "MustCompile"):
            args = _go_args(node)
            return _go_str(args[0]) if len(args) == 1 else None
        return None

    def _coll(self, node, scope) -> bool:
        if node.type == "identifier":
            return _gtext(node) in self.colls and _gtext(node) not in scope
        return _go_literal_coll(node)

    @staticmethod
    def _subject(node) -> dict | None:
        """x, filepath.Clean(x), or the host of a parsed URL u (u.Host, u.Hostname())."""
        if node.type == "identifier":
            return {"name": _gtext(node)}
        if node.type == "parenthesized_expression":
            return _GoFile._subject(_named(node)[0])
        if node.type == "selector_expression":
            operand = node.child_by_field_name("operand")
            if operand.type != "identifier":
                return None
            field = _gtext(node.child_by_field_name("field"))
            if field == "Host":
                return {"name": _gtext(operand), "host": "prop"}
            return {"name": f"{_gtext(operand)}.{field}"}  # one field (_ir_sink_var)
        if node.type != "call_expression":
            return None
        args = _go_args(node)
        if _go_qual(node) in (("filepath", "Clean"), ("path", "Clean")) and len(args) == 1:
            if args[0].type == "identifier":
                return {"name": _gtext(args[0]), "collapsed": True}
            return None
        fn = node.child_by_field_name("function")
        if fn.type == "selector_expression" and not args:
            operand = fn.child_by_field_name("operand")
            if (
                operand.type == "identifier"
                and _gtext(fn.child_by_field_name("field")) == "Hostname"
            ):
                return {"name": _gtext(operand), "host": "prop"}
        return None

    def _prefix(self, node, scope) -> dict:
        return {"value": self._str(node, scope), "sep": self._ends_sep(node, scope)}

    def _str(self, node, scope) -> str | None:
        if node.type in ("interpreted_string_literal", "raw_string_literal"):
            return _go_str(node)
        if self._separator(node):
            return "/"  # as a value only to tell a bare separator from a base
        if node.type == "identifier":
            name = _gtext(node)
            return self.consts.get(name) if name not in scope else None
        if node.type == "binary_expression" and _gtext(node.child_by_field_name("operator")) == "+":
            left = self._str(node.child_by_field_name("left"), scope)
            right = self._str(node.child_by_field_name("right"), scope)
            return left + right if left is not None and right is not None else None
        return None

    def _is_const(self, node, scope) -> bool:
        if node.type in ("interpreted_string_literal", "raw_string_literal"):
            return _go_str(node) is not None
        if node.type == "identifier":
            return _gtext(node) in self.consts and _gtext(node) not in scope
        if node.type == "binary_expression" and _gtext(node.child_by_field_name("operator")) == "+":
            return self._is_const(node.child_by_field_name("left"), scope) and self._is_const(
                node.child_by_field_name("right"), scope
            )
        return self._separator(node)

    def _ends_sep(self, node, scope) -> bool:
        if node.type == "binary_expression" and _gtext(node.child_by_field_name("operator")) == "+":
            return self._is_const(node.child_by_field_name("left"), scope) and self._ends_sep(
                node.child_by_field_name("right"), scope
            )
        if self._separator(node):
            return True
        return (self._str(node, scope) or "").endswith(("/", "\\"))

    @staticmethod
    def _separator(node) -> bool:
        """string(os.PathSeparator) or string(filepath.Separator)."""
        if node.type != "call_expression" or _go_qual(node) != (None, "string"):
            return False
        args = _go_args(node)
        return len(args) == 1 and _gtext(args[0]) in _GO_SEPARATORS
