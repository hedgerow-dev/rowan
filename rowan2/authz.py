"""Opt-in authorization check (`rowan2 scan --authz`): a Go gin route that is marked
admin or internal but reachable by any logged-in user (CWE-862).

A route is reported when all of these hold:

* its path has a segment starting `admin` or `internal` (a leading `_` ignored), or its
  line carries a comment such as "Internal API only" or "admin only";
* its middleware chain, built the way gin builds it (Group() copies the parent's chain,
  Use() appends, route-level handlers come before the last one), holds a login
  middleware (its name says auth, jwt, token, session or login);
* no middleware in that chain and no handler of that name is a role gate (below);
* the handler reads request input (Param, Query, PostForm, Bind..., FormFile), so the
  caller steers what it does.

A role gate is a call named for a privilege (IsAdmin, CheckPermission, Accessible,
RequireRole, Enforce...) other than a zero-argument function of an imported package
(a licence or feature flag), or an `if` that denies on a negated privilege field
(`!user.IsSuperuser`, `user.Role != "admin"`). A check that denies superusers is not
one. Middleware calls are followed through rowan2.resolve_go's edges; handlers are
method values, so they are found by name, and when several functions share the name
any gate among them suppresses the finding (assumption "name-match-handler").

Everything here is syntax, so the evidence tier is pattern-only and severity at most
medium. A gate the handler delegates to a service it calls is not seen.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from rowan2 import opengrep
from rowan2.resolve_go import _Offsets, _parser, _text
from rowan2.resolve_py import CallEdge
from rowan2.schema import (
    Assumption,
    EvidenceTier,
    Finding,
    FlowStep,
    Severity,
    StepKind,
)

RULE = "go-gin-privileged-route-login-only"
GIN = '"github.com/gin-gonic/gin"'
METHODS = frozenset(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "Any"])
MAX_HELPER_DEPTH = 3  # route-registering helpers followed, one inside another

MARK_COMMENT = re.compile(
    r"(?i)\binternal\s+(api|use|only)\b|\badmin(istrator)?s?\s+only\b|\bonly\s+for\s+admins?\b"
)
LOGIN = re.compile(r"(?i)auth|jwt|token|session|login")
PRIV_CALL = re.compile(
    r"(?i)admin|superuser|role|permission|privilege|rbac|casbin|authoriz|enforce|policy"
    r"|staff|owner|accessible|checkaccess|hasaccess|canaccess"
)
PRIV_FIELD = re.compile(r"(?i)admin|superuser|role|permission|privilege|staff|owner")
INPUT_CALL = re.compile(
    r"^(Should)?Bind|^(Default|Get)?(Query|PostForm)|^Param$|^FormFile$|^MultipartForm$"
    r"|^GetRawData$"
)


@dataclass
class _Mw:
    """One middleware in a chain: its expression and where it was registered."""

    node: object
    file: str
    line: int
    snippet: str


@dataclass
class _Group:
    prefix: str
    chain: list[_Mw] = field(default_factory=list)


@dataclass
class _Route:
    method: str
    path: str
    chain: list[_Mw]
    handler: object
    file: str
    line: int
    snippet: str
    comment: str


class _Repo:
    def __init__(self, root: Path, edges: list[CallEdge]):
        self.parser = _parser()
        self.trees: dict[str, object] = {}
        self.lines: dict[str, list[str]] = {}
        self.offsets: dict[str, _Offsets] = {}
        self.imports: dict[str, set[str]] = {}
        self.funcs: dict[tuple[str, int], object] = {}  # (file, decl line) -> node
        self.by_name: dict[str, list[tuple[str, object]]] = {}
        for rel in opengrep.sources(root, {"go"}):
            data = opengrep.read_source(root / rel, root)  # bounded, no symlinks
            if data is None:
                continue
            tree = self.parser.parse(data)
            self.trees[rel] = tree
            # rows as tree-sitter counts them: str.splitlines also splits at \f, \v and more
            self.lines[rel] = data.decode("utf-8", errors="replace").split("\n")
            self.offsets[rel] = _Offsets(data)
            self.imports[rel] = _import_names(tree.root_node)
            for node in _walk(tree.root_node):
                if node.type in ("function_declaration", "method_declaration"):
                    name = node.child_by_field_name("name")
                    self.funcs[(rel, node.start_point[0] + 1)] = node
                    self.by_name.setdefault(_text(name), []).append((rel, node))
        self.edges = {(e.file, e.line, e.col): e for e in edges}

    def callee(self, rel: str, call) -> tuple[str, object] | None:
        """The repo function a call resolves to through the Go resolver's edges."""
        fn = call.child_by_field_name("function")
        token = fn.child_by_field_name("field") if fn.type == "selector_expression" else fn
        if token is None:
            return None
        col = self.offsets[rel].col(token.start_point, token.start_byte)
        edge = self.edges.get((rel, token.start_point[0] + 1, col))
        if edge is None or edge.callee_file is None or edge.callee_line is None:
            return None
        node = self.funcs.get((edge.callee_file, edge.callee_line))
        return (edge.callee_file, node) if node is not None else None


def scan_go(root: Path, edges: list[CallEdge]) -> list[Finding]:
    """The rule's findings for the Go files under root, given rowan2.resolve_go's edges."""
    root = Path(root).resolve()
    repo = _Repo(root, edges)
    routes: list[_Route] = []
    for rel, tree in sorted(repo.trees.items()):
        # A test's router is not what is deployed.
        if rel.endswith("_test.go") or GIN not in "\n".join(repo.lines[rel]):
            continue
        for node in _walk(tree.root_node):
            if node.type in ("function_declaration", "method_declaration"):
                env = _engine_params(node)  # gin.New() and gin.Default() add to it
                _walk_body(repo, rel, node.child_by_field_name("body"), env, routes, 0)
    # A route table reached several ways (walked on its own and from a main that
    # passes it the engine) is reported only if every way leaves the route unguarded.
    verdicts: dict[tuple[str, int], list[Finding | None]] = {}
    for route in routes:
        verdicts.setdefault((route.file, route.line), []).append(_check(repo, route))
    return [found[0] for _, found in sorted(verdicts.items()) if all(found)]


def _check(repo: _Repo, route: _Route) -> Finding | None:
    segments = [s.lstrip("_").lower() for s in route.path.split("/") if s and s[0] not in ":*"]
    marked = any(s.startswith(("admin", "internal")) for s in segments)
    if not marked and not MARK_COMMENT.search(route.comment):
        return None
    login = None
    for mw in route.chain:
        name = _callee_name(mw.node)
        m_rel, body = _mw_body(repo, mw)
        # A middleware the repo defines but that could not be followed may be a gate.
        if body is None and mw.node.type != "func_literal" and name in repo.by_name:
            return None
        if PRIV_CALL.search(name) or _has_gate(repo, m_rel, body):
            return None
        if login is None and LOGIN.search(name):
            login = mw
    if login is None:
        return None
    handlers = _handlers(repo, route)
    if not handlers:
        return None
    for rel, node in handlers:
        if _has_gate(repo, rel, node):
            return None
    if not any(_reads_input(node) for _, node in handlers):
        return None

    h_rel, h_node = handlers[0]
    h_name = _text(h_node.child_by_field_name("name")) if h_node.type != "func_literal" else ""
    assumptions = []
    if len(handlers) > 1:
        assumptions.append(
            Assumption(
                kind="name-match-handler",
                file=route.file,
                line=route.line,
                detail=f"{len(handlers)} functions are named {h_name}; none checks a role",
            )
        )
    h_line = h_node.start_point[0] + 1
    flow = [
        FlowStep(
            file=login.file,
            line=login.line,
            snippet=login.snippet,
            kind=StepKind.propagate,
            note=f"the route's only check: {_callee_name(login.node)} (login, no role)",
        ),
        FlowStep(
            file=h_rel,
            line=h_line,
            snippet=repo.lines[h_rel][h_line - 1].strip(),
            kind=StepKind.propagate,
            note="handler reads request input and checks no role or permission",
        ),
        FlowStep(
            file=route.file,
            line=route.line,
            snippet=route.snippet,
            kind=StepKind.sink,
            note=f"{route.method} {route.path} is marked admin or internal",
        ),
    ]
    return Finding(
        rule=RULE,
        cwe="CWE-862",
        base_severity=Severity.medium,
        evidence_tier=EvidenceTier.pattern_only,
        flow=flow,
        assumptions=assumptions,
        message=(
            f"{route.method} {route.path} is marked admin or internal but any logged-in "
            f"user can call it: its only middleware check is {_callee_name(login.node)} "
            f"and the handler {h_name or '(inline)'} checks no role or permission."
        ),
    )


# ---------------------------------------------------------------------------
# Route tables
# ---------------------------------------------------------------------------


def _engine_params(func) -> dict[str, _Group]:
    """Parameters of type *gin.Engine: the roots of a route table."""
    env = {}
    params = func.child_by_field_name("parameters")
    for p in params.named_children if params is not None else []:
        t = p.child_by_field_name("type")
        if t is not None and _text(t).replace(" ", "") in ("*gin.Engine", "gin.Engine"):
            for name in p.children_by_field_name("name"):
                env[_text(name)] = _Group("")
    return env


def _walk_body(repo: _Repo, rel: str, body, env: dict, routes: list, depth: int) -> None:
    """Follow gin's group, Use and route calls through one function body, in order."""
    if body is None:
        return
    for node in _walk(body, skip=("func_literal",)):
        if node.type in ("short_var_declaration", "assignment_statement"):
            left = node.child_by_field_name("left").named_children
            right = node.child_by_field_name("right").named_children
            for name, value in zip(left, right, strict=False):
                group = _group_of(repo, rel, value, env)
                if name.type == "identifier":
                    if group is not None:
                        env[_text(name)] = group
                    elif _text(name) in env:
                        del env[_text(name)]  # reassigned to something not a group
            continue
        if node.type == "call_expression" and node.parent.type == "expression_statement":
            _statement_call(repo, rel, node, env, routes, depth)


def _group_of(repo: _Repo, rel: str, value, env: dict) -> _Group | None:
    """The group a value is: `g.Group("/p", mws...)`, `gin.New()`, `gin.Default()`."""
    if value.type != "call_expression":
        if value.type == "identifier" and _text(value) in env:
            return env[_text(value)]
        return None
    fn = value.child_by_field_name("function")
    if fn.type != "selector_expression":
        return None
    operand, method = fn.child_by_field_name("operand"), _text(fn.child_by_field_name("field"))
    if _text(operand) == "gin" and method in ("New", "Default"):
        return _Group("")
    parent = env.get(_text(operand))
    if parent is None or method != "Group":
        return None
    args = value.child_by_field_name("arguments").named_children
    if not args or _string(args[0]) is None:
        return None
    return _Group(parent.prefix + _string(args[0]), parent.chain + _mws(repo, rel, args[1:]))


def _statement_call(repo: _Repo, rel: str, call, env: dict, routes: list, depth: int) -> None:
    fn = call.child_by_field_name("function")
    args = call.child_by_field_name("arguments").named_children
    if fn.type == "selector_expression":
        group = env.get(_text(fn.child_by_field_name("operand")))
        method = _text(fn.child_by_field_name("field"))
        if group is not None:
            if method == "Use":
                group.chain.extend(_mws(repo, rel, args))
                return
            if method == "Handle" and len(args) >= 3 and _string(args[0]) is not None:
                _add_route(repo, rel, call, group, _string(args[0]), args[1:], routes)
                return
            if method in METHODS and len(args) >= 2:
                _add_route(repo, rel, call, group, method, args, routes)
                return
    # A helper the group is passed to: follow it with its parameter bound to the group.
    if depth >= MAX_HELPER_DEPTH:
        return
    bound = {i: env[_text(a)] for i, a in enumerate(args) if _text(a) in env}
    if not bound:
        return
    target = repo.callee(rel, call)
    if target is None:
        return
    t_rel, t_node = target
    names = []
    params = t_node.child_by_field_name("parameters")
    for p in params.named_children if params is not None else []:
        names += [_text(n) for n in p.children_by_field_name("name")] or ["_"]
    inner = {names[i]: g for i, g in bound.items() if i < len(names)}
    _walk_body(repo, t_rel, t_node.child_by_field_name("body"), inner, routes, depth + 1)


def _add_route(repo, rel, call, group: _Group, method: str, args, routes: list) -> None:
    path = _string(args[0])
    if path is None:
        return
    line = call.start_point[0] + 1
    text = repo.lines[rel][line - 1]
    comment = ""
    nxt = call.parent.next_sibling if call.parent is not None else None
    if nxt is not None and nxt.type == "comment" and nxt.start_point[0] == call.end_point[0]:
        comment = _text(nxt)
    routes.append(
        _Route(
            method=method,
            path=group.prefix + path,
            chain=group.chain + _mws(repo, rel, args[1:-1]),
            handler=args[-1],
            file=rel,
            line=line,
            snippet=text.strip(),
            comment=comment,
        )
    )


def _mws(repo: _Repo, rel: str, args) -> list[_Mw]:
    out = []
    for a in args:
        line = a.start_point[0] + 1
        out.append(_Mw(a, rel, line, repo.lines[rel][line - 1].strip()))
    return out


# ---------------------------------------------------------------------------
# Function bodies
# ---------------------------------------------------------------------------


def _mw_body(repo: _Repo, mw: _Mw) -> tuple[str, object | None]:
    """The function a middleware expression runs: an inline func, a call resolved
    through the edges (`r.auth.AuthMiddleware()`), or a function value found by name."""
    node = mw.node
    if node.type == "func_literal":
        return mw.file, node
    if node.type == "call_expression":
        target = repo.callee(mw.file, node)
        return target if target is not None else (mw.file, None)
    defs = repo.by_name.get(_callee_name(node), [])
    return defs[0] if len(defs) == 1 else (mw.file, None)


def _handlers(repo: _Repo, route: _Route) -> list[tuple[str, object]]:
    node = route.handler
    if node.type == "func_literal":
        return [(route.file, node)]
    if node.type not in ("identifier", "selector_expression"):
        return []
    # Only gin handlers: a service method of the same name is not a candidate.
    return [(rel, f) for rel, f in repo.by_name.get(_callee_name(node), []) if _ctx_params(f)]


def _has_gate(repo: _Repo, rel: str, func) -> bool:
    if func is None:
        return False
    packages = repo.imports.get(rel, set())
    for node in _walk(func):
        if node.type == "call_expression":
            name = _callee_name(node.child_by_field_name("function"))
            if not PRIV_CALL.search(name):
                continue
            if not _package_func(node, packages):
                return True
        elif node.type == "if_statement":
            cond = node.child_by_field_name("condition")
            if cond is not None and _negated_privilege(cond, packages):
                return True
    return False


def _package_func(call, packages: set[str]) -> bool:
    """A zero-argument call of an imported package's function: `license.IsAdminAvailable()`
    asks about the server, not about the caller."""
    fn = call.child_by_field_name("function")
    return (
        fn.type == "selector_expression"
        and _text(fn.child_by_field_name("operand")) in packages
        and not call.child_by_field_name("arguments").named_children
    )


def _negated_privilege(cond, packages: set[str]) -> bool:
    """`!x.IsAdmin`, `!*u.IsSuperuser`, `u.Role != "admin"`: a test that denies the
    unprivileged. `u.IsSuperuser != nil` is a presence test, not a gate."""
    for node in _walk(cond):
        if node.type == "unary_expression" and _text(node.child_by_field_name("operator")) == "!":
            if _mentions_privilege(node.child_by_field_name("operand"), packages):
                return True
        if node.type == "binary_expression":
            op = _text(node.child_by_field_name("operator"))
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if op == "!=" and "nil" not in (_text(left), _text(right)):
                if _mentions_privilege(left, packages) or _mentions_privilege(right, packages):
                    return True
    return False


def _mentions_privilege(node, packages: set[str]) -> bool:
    for n in _walk(node):
        if n.type in ("identifier", "field_identifier") and PRIV_FIELD.search(_text(n)):
            if not _inside_package_func(n, node, packages):
                return True
    return False


def _inside_package_func(n, top, packages: set[str]) -> bool:
    while n is not None:
        if n.type == "call_expression" and _package_func(n, packages):
            return True
        if n == top:
            break
        n = n.parent
    return False


def _ctx_params(func) -> set[str]:
    """The names of a function's *gin.Context parameters."""
    params = func.child_by_field_name("parameters")
    ctx = set()
    for p in params.named_children if params is not None else []:
        t = p.child_by_field_name("type")
        if t is not None and _text(t).replace(" ", "") == "*gin.Context":
            ctx |= {_text(n) for n in p.children_by_field_name("name")}
    return ctx


def _reads_input(func) -> bool:
    """Whether the handler reads the request through its *gin.Context parameter."""
    ctx = _ctx_params(func)
    for node in _walk(func):
        if node.type != "call_expression":
            continue
        fn = node.child_by_field_name("function")
        if fn.type != "selector_expression":
            continue
        if _text(fn.child_by_field_name("operand")) in ctx and INPUT_CALL.search(
            _text(fn.child_by_field_name("field"))
        ):
            return True
    return False


# ---------------------------------------------------------------------------
# Syntax helpers
# ---------------------------------------------------------------------------


def _walk(node, skip: tuple[str, ...] = ()):
    """Every node under `node` in source order, not entering node types in `skip`."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed([c for c in n.children if c.type not in skip]))


def _callee_name(node) -> str:
    """The last name of a call's function, a selector or an identifier."""
    if node is None:
        return ""
    if node.type == "call_expression":
        node = node.child_by_field_name("function")
    if node.type == "selector_expression":
        return _text(node.child_by_field_name("field"))
    return _text(node) if node.type == "identifier" else ""


def _string(node) -> str | None:
    if node.type == "interpreted_string_literal":
        return _text(node)[1:-1]
    if node.type == "raw_string_literal":
        return _text(node)[1:-1]
    return None


def _import_names(root) -> set[str]:
    names = set()
    for node in _walk(root):
        if node.type != "import_spec":
            continue
        alias = node.child_by_field_name("name")
        path = _string(node.child_by_field_name("path")) or ""
        names.add(_text(alias) if alias is not None else path.rsplit("/", 1)[-1])
    return names
