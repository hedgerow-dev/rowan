"""Opt-in authorization check (`rowan scan --authz`): a Go gin, FastAPI or Flask route
that is marked admin or internal but reachable by any logged-in user (CWE-862).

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

Python (scan_py) applies the same rules on the `ast` of FastAPI and Flask apps. The
chain is what the route depends on: `Depends(f)` and `Security(f)` in the handler's
parameters (also through an `Annotated` alias such as `CurrentUser`), `dependencies=`
on the route, its APIRouter and each include_router() that mounts it, and for Flask
the view's decorators (`@login_required`) and its blueprint's before_request hooks.
A dependency is followed into its own dependencies and into the repo functions it
calls, a few deep, by name; a role gate anywhere there suppresses the route. Input is
a handler parameter that is not a dependency, or Flask's `request.args`, `.form`...

Everything here is syntax, so the evidence tier is pattern-only and severity at most
medium. A gate the handler delegates to a service it calls is not seen.

The same pass reports IDOR (IDOR_RULE, CWE-639, docs/v2/idor.md): a route with a login
whose request id (a path variable, or a parameter named for an id) keys an ORM read of
a repo model, or a raw SQL SELECT of an owned table, in the handler or in a repo
function it passes the id to, where no value
of the logged-in user is in the query or compared with the record in a test that ends
the request. A role gate on the route suppresses it, as above.

It also reports a route with no login at all (AUTHN_RULE, CWE-306) in an app whose
routes mostly require one: at least two routes have a login (or a gate) and they are
no fewer than the open ones. A route is open only when nothing in its chain or its
handler may be an auth check this pass does not model (AUTH_WORD: an API key header, a
session read, a guard named for access, a dependency or hook whose body checks auth).
Routes meant to be public (sign-in, health,
docs, PUBLIC_SEGMENT) and the root path are left out, and an app with an auth-named
middleware (add_middleware, Middleware(...), or an @app.middleware function that
mentions auth) is skipped whole, since its routes are guarded outside their chains.

For MCP servers built with FastMCP (the MCP SDK's or fastmcp's), it reports a server
served over HTTP on a non-loopback host with no auth argument (MCP_HTTP_RULE, CWE-306),
and a custom write route whose handler checks no auth (MCP_ROUTE_RULE, CWE-306): both
libraries document that the server's auth never covers custom routes. A host is read
only as a literal or an environment default; a server reached through a config object
is not seen.

In any Python function it reports an auth check skipped while its secret is not set,
where the secret ships empty (UNSET_RULE, CWE-306): `if not key: return True` before
the key is compared, or `if secret:` around a compare-and-reject with nothing that
refuses otherwise. The default is read from an env lookup or the config classes'
fields of that name; a secret whose default is not found is not reported.
"""

from __future__ import annotations

import ast
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path

from rowan2 import opengrep, resolve_ts, stores
from rowan2.resolve_go import _Offsets, _parser, _text
from rowan2.resolve_py import CallEdge, _dotted, _unsubscript
from rowan2.schema import (
    Assumption,
    Entry,
    EvidenceTier,
    Finding,
    FlowStep,
    Severity,
    SourceKind,
    StepKind,
    unshipped,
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
# The same without ownership and object access: what makes a route a role gate for the
# IDOR check, whose own guard logic decides what an owner check scopes.
ROLE_CALL = re.compile(
    r"(?i)admin|superuser|role|permission|privilege|rbac|casbin|authoriz|enforce|policy|staff"
)
ROLE_FIELD = re.compile(r"(?i)admin|superuser|role|permission|privilege|staff")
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


def scan_go(root: Path, edges: list[CallEdge], deadline: float | None = None) -> list[Finding]:
    """The rule's findings for the Go files under root, given rowan2.resolve_go's edges."""
    if deadline is not None and time.monotonic() >= deadline:
        return []
    root = Path(root).resolve()
    repo = _Repo(root, edges)
    by_origin: list[tuple[tuple[str, int], list[_Route]]] = []
    called: set[tuple[str, int]] = set()
    for rel, tree in sorted(repo.trees.items()):
        if deadline is not None and time.monotonic() >= deadline:
            break
        # A test's router is not what is deployed.
        if rel.endswith("_test.go") or GIN not in "\n".join(repo.lines[rel]):
            continue
        for node in _walk(tree.root_node):
            if node.type in ("function_declaration", "method_declaration"):
                env = _engine_params(node)  # gin.New() and gin.Default() add to it
                here: list[_Route] = []
                _walk_body(repo, rel, node.child_by_field_name("body"), env, here, 0, called)
                by_origin.append(((rel, node.start_point[0]), here))
    routes = [r for origin, here in by_origin if origin not in called for r in here]
    # A route table reached several ways (walked on its own and from a main that
    # passes it the engine) is reported only if every way leaves the route unguarded.
    verdicts: dict[tuple[str, int], list[Finding | None]] = {}
    for route in routes:
        if deadline is not None and time.monotonic() >= deadline:
            break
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


def _walk_body(
    repo: _Repo, rel: str, body, env: dict, routes: list, depth: int, called: set
) -> None:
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
            _statement_call(repo, rel, node, env, routes, depth, called)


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


def _statement_call(
    repo: _Repo, rel: str, call, env: dict, routes: list, depth: int, called: set
) -> None:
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
    called.add((t_rel, t_node.start_point[0]))
    names = []
    params = t_node.child_by_field_name("parameters")
    for p in params.named_children if params is not None else []:
        names += [_text(n) for n in p.children_by_field_name("name")] or ["_"]
    inner = {names[i]: g for i, g in bound.items() if i < len(names)}
    _walk_body(repo, t_rel, t_node.child_by_field_name("body"), inner, routes, depth + 1, called)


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


# ---------------------------------------------------------------------------
# Python: FastAPI and Flask
# ---------------------------------------------------------------------------

PY_RULE = "py-privileged-route-login-only"
# Not "session": in FastAPI `Depends(get_session)` is the database.
PY_LOGIN = re.compile(r"(?i)auth|jwt|token|login|current_?(active_?)?user|verified_?user")
AUTHN_RULE = "py-route-without-login"
# A name or string that may be an auth check the pass does not model: a route that
# holds one is not called open.
AUTH_WORD = re.compile(
    r"(?i)auth|jwt|token|login|session|api_?key|credential|password|secret|signature"
    r"|access|permission|role|admin|verify|guard|protect|principal|identity|current_?user"
)
# Path segments of routes meant to be public: sign-in flows, health checks, API docs.
# Words may be joined by - or _ (health-check, sign_up).
PUBLIC_SEGMENT = re.compile(
    r"(?i)^(log[_-]?(in|out)|sign[_-]?(in|up|out)|register|auth[\w-]*|oauth[\w-]*|callback"
    r"|token|refresh|(reset|forgot|recover)[\w-]*|health[\w-]*|ready[\w-]*|live[\w-]*|status"
    r"|ping|version|docs|redoc|openapi(\.json)?|swagger[\w-]*|static|assets|metrics"
    r"|favicon\.ico|robots\.txt|\.well-known)$"
)
# Public content/asset segments exempted only for safe read methods (GET/HEAD/OPTIONS),
# never for mutating routes (e.g. PATCH /users/{id}/privacy or PUT /admin/tos).
PUBLIC_READ_SEGMENT = re.compile(
    r"(?i)^(favicon\.(ico|svg|png|webp)|sitemap\.xml|(rss|feed|atom)\.xml"
    r"|llms(-full)?\.txt|public|captcha|tos|privacy)$"
)
METHODS_PY = frozenset(["get", "post", "put", "patch", "delete", "head", "options"])
ROUTERS = {
    "FastAPI": "fastapi",
    "APIRouter": "fastapi",
    "Starlette": "starlette",
    "Flask": "flask",
    "Blueprint": "flask",
    "Namespace": "flask",  # Flask-RESTX
    "Api": "flask",  # Flask-RESTful, Flask-RESTX
}
APP_ROUTERS = frozenset(["FastAPI", "Flask", "Starlette"])
# A Flask-RESTful or RESTX resource: a class of these (or of a subclass) whose methods
# named for HTTP methods handle the route it is added at.
RESOURCE_BASES = frozenset(["Resource", "MethodView"])
# Calls that mount a router on an app or another router, and the keyword that sets the
# prefix there. A Flask or RESTX one replaces the router's own; FastAPI's goes in front.
MOUNT_CALLS = {
    "include_router": "prefix",
    "register_blueprint": "url_prefix",
    "add_namespace": "path",
}
RESOURCE_ADD = re.compile(r"^add_\w*resource$")
DJANGO_ROUTES = frozenset(["path", "re_path", "url"])
# Views that look up one record by the URL's pk themselves.
DRF_VIEWS = frozenset(
    [
        "ModelViewSet", "ReadOnlyModelViewSet", "RetrieveAPIView", "RetrieveUpdateAPIView",
        "RetrieveDestroyAPIView", "RetrieveUpdateDestroyAPIView", "UpdateAPIView",
        "DestroyAPIView", "RetrieveModelMixin", "UpdateModelMixin", "DestroyModelMixin",
    ]
)  # fmt: skip
DRF_LIST_VIEWS = frozenset(["ListAPIView", "ListCreateAPIView"])
DJANGO_LIST = DRF_LIST_VIEWS | {"ListView"}
DJANGO_SINGLE = DRF_VIEWS | {"DetailView", "UpdateView", "DeleteView"}
DJANGO_LOGIN = frozenset(["LoginRequiredMixin"])
DJANGO_GATES = frozenset(["PermissionRequiredMixin", "UserPassesTestMixin"])
DRF_LOGIN = frozenset(["IsAuthenticated", "IsAuthenticatedOrReadOnly"])
SCOPING = frozenset(["get_queryset", "get_object"])
# Lookups that raise when nothing matches, so a scoped one is a check.
RAISING_LOOKUPS = frozenset(["get", "get_object_or_404", "get_or_404", "one", "first_or_404"])
DJANGO_INPUT = frozenset(["GET", "POST", "body", "FILES", "data", "query_params"])
PY_METHODS = frozenset(
    ["get", "post", "put", "patch", "delete", "api_route", "route", "options", "head"]
)
FLASK_INPUT = frozenset(["args", "form", "json", "get_json", "files", "values", "data", "get_data"])
REQUEST_INPUT = frozenset(["json", "form", "body", "query_params", "path_params", "stream"])
# Words that make a privilege-named call a check rather than an action on a role.
PREDICATE = frozenset(
    ["is", "has", "can", "require", "requires", "check", "ensure", "verify", "enforce"]
)
NOT_INPUT = frozenset(["Request", "Response", "BackgroundTasks", "WebSocket", "HTTPConnection"])


@dataclass
class _PyRouter:
    kind: str  # "fastapi", "starlette", or "flask"
    prefix: str
    deps: list  # [(file, expr)]: what each route of the router depends on
    is_app: bool = False
    mw_exprs: list = field(default_factory=list)  # [(file, cls_expr)] from middleware=[...]


_PY_SQL_WRITE_HINT = re.compile(rb"(?i)(?:create\s+table|insert\s+into|update\s+)")
_PY_MCP_HINT = re.compile(
    rb"\b(?:FastMCP|custom_route|SseServerTransport|StreamableHTTPSessionManager)\b"
)
_PY_MIDDLEWARE_HINT = re.compile(rb"(?i)middleware")
_PY_DJANGO_HINT = re.compile(rb"\b(?:django|rest_framework)\b")
_PY_DRF_SETTINGS_HINT = re.compile(rb"\bREST_FRAMEWORK\b")
_PY_SECRET_HINT = re.compile(rb"(?i)(?:key|secret|token|password)")
_PY_REFUSE_HINT = re.compile(
    rb"(?i)(?:401|403|abort|exception|error|response|http|unauthori|forbidden|permission|denied|auth)"
)
_PY_STARLETTE_HINT = re.compile(rb"\bstarlette\b")
_PY_ROUTE_HINT = re.compile(
    rb"(?:@|\b(?:Resource|MethodView|FastAPI|APIRouter|Starlette|Route|Flask|Blueprint|Namespace|Api)\b|add_\w*resource)"
)
_PY_WEB_FILE_HINT = re.compile(
    rb"(?:\b(?:FastAPI|APIRouter|Starlette|Flask|Blueprint|Namespace|Api|django|rest_framework|Resource|MethodView|FastMCP|custom_route|SseServerTransport|StreamableHTTPSessionManager)\b|add_\w*resource|@[^\n]*\.(?:get|post|put|patch|delete|route|api_route|head|options|before_request|before_app_request)\b)"
)
_PY_CLASS_HINT = re.compile(rb"^\s*class\s+", re.M)


class _LazyLines:
    """Reads and caches a file's lines only when a finding actually needs them."""

    def __init__(self, root: Path):
        self._root = root
        self._cache: dict[str, list[str]] = {}

    def __getitem__(self, rel: str) -> list[str]:
        lines = self._cache.get(rel)
        if lines is None:
            data = opengrep.read_source(self._root / rel, self._root)
            lines = data.decode("utf-8", errors="replace").split("\n") if data is not None else []
            self._cache[rel] = lines
        return lines


class _LazyTrees:
    """Bounded LRU cache of parsed Python ASTs with O(1) node lookup by (line, name)."""

    def __init__(self, root: Path, parsed: dict[str, ast.Module] | None = None, maxsize: int = 256):
        self._root = root
        self._parsed = parsed or {}
        self._maxsize = maxsize
        self._cache: OrderedDict[str, tuple[ast.Module, dict] | None] = OrderedDict()
        self._parsed_idx: dict[str, dict] = {}

    def _entry(self, rel: str) -> tuple[ast.Module, dict] | None:
        if rel in self._parsed:
            tree = self._parsed[rel]
            idx = self._parsed_idx.get(rel)
            if idx is None:
                idx = _index_nodes(tree)
                self._parsed_idx[rel] = idx
            return tree, idx
        if rel in self._cache:
            self._cache.move_to_end(rel)
            return self._cache[rel]
        data = opengrep.read_source(self._root / rel, self._root)
        tree = opengrep.parse_python(data) if data is not None else None
        entry = (tree, _index_nodes(tree)) if tree is not None else None
        self._cache[rel] = entry
        while len(self._cache) > self._maxsize:
            self._cache.popitem(last=False)
        return entry

    def get(self, rel: str) -> ast.Module | None:
        entry = self._entry(rel)
        return entry[0] if entry is not None else None

    def __getitem__(self, rel: str) -> ast.Module:
        tree = self.get(rel)
        if tree is None:
            raise KeyError(rel)
        return tree

    def node(self, rel: str, lineno: int, name: str, is_class: bool):
        entry = self._entry(rel)
        return entry[1].get((lineno, name, is_class)) if entry is not None else None


def _index_nodes(tree: ast.Module) -> dict[tuple[int, str, bool], ast.AST]:
    idx: dict[tuple[int, str, bool], ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            idx.setdefault((node.lineno, node.name, True), node)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            idx.setdefault((node.lineno, node.name, False), node)
    return idx


@dataclass
class _PyRepo:
    trees: _LazyTrees = field(default_factory=lambda: _LazyTrees(Path(".")))
    lines: dict | _LazyLines = field(default_factory=dict)
    parsed_files: set[str] = field(default_factory=set)
    imports: dict = field(default_factory=dict)  # file -> {local name: dotted target}
    modules: dict = field(default_factory=dict)  # file -> dotted module name
    funcs: dict = field(default_factory=dict)  # name -> [(file, lineno, def_name)]
    aliases: dict = field(default_factory=dict)  # `CurrentUser = Annotated[.., Depends()]`
    instances: dict = field(default_factory=dict)  # `allow = RoleChecker(...)` -> classes
    models: set = field(default_factory=set)  # owned ORM model class names (_py_owned)
    model_info: dict = field(
        default_factory=dict
    )  # class -> (table, owner field, keys, is_membership)
    tables: set = field(default_factory=set)  # owned raw SQL tables (_sql_owned_tables_in_tree)
    class_defs: dict = field(default_factory=dict)  # class name -> [(file, lineno, bases)]
    method_class: dict = field(default_factory=dict)  # (file, lineno) -> its class's name
    type_aliases: dict = field(default_factory=dict)  # `X = Annotated[T, ...]`: X -> that
    routers: dict = field(default_factory=dict)  # (file, var) -> _PyRouter
    # A router's includes: (parent key or None, prefix, deps), for each place it is mounted.
    mounts: dict = field(default_factory=dict)
    field_required: set[str] = field(default_factory=set)
    field_all_empty: dict[str, bool] = field(default_factory=dict)
    sql_write_files: set[str] = field(default_factory=set)
    mcp_files: set[str] = field(default_factory=set)
    mcp_app_files: set[str] = field(default_factory=set)
    middleware_files: set[str] = field(default_factory=set)
    django_files: set[str] = field(default_factory=set)
    starlette_files: set[str] = field(default_factory=set)
    drf_settings_files: set[str] = field(default_factory=set)
    secret_refuse_files: set[str] = field(default_factory=set)
    route_files: set[str] = field(default_factory=set)
    resource_files: set[str] = field(default_factory=set)
    self_attr_cache: dict[tuple[str, str], set[str] | None] = field(default_factory=dict)
    func_gate: dict[tuple[str, int], tuple[bool, bool]] = field(default_factory=dict)
    func_callees: dict[tuple[str, int], tuple[str, ...]] = field(default_factory=dict)
    calls_gate_cache: dict[tuple[str, int, bool], bool] = field(default_factory=dict)

    def iter_funcs(self, name: str):
        for rel, lineno, def_name in self.funcs.get(name, ()):
            node = self.trees.node(rel, lineno, def_name, False)
            if node is not None:
                yield rel, node

    def iter_classes(self, name: str):
        for rel, lineno, _ in self.class_defs.get(name, ()):
            node = self.trees.node(rel, lineno, name, True)
            if node is not None:
                yield rel, node


def scan_py(root: Path, deadline: float | None = None) -> list[Finding]:
    """The rule's findings for the FastAPI, Starlette, Flask, and Django apps under root."""
    if deadline is not None and time.monotonic() >= deadline:
        return []
    repo = _py_repo(root, deadline=deadline)
    if deadline is not None and time.monotonic() >= deadline:
        return []
    repo.models = _py_owned(repo.model_info)
    findings = []
    idor_seen: set[tuple[str, int]] = set()
    collection_seen: set[tuple[str, int]] = set()
    app_roots = {k for k, r in repo.routers.items() if r.is_app}
    apps_by_kind: dict[str, list[tuple[str, str]]] = {}
    for k in app_roots:
        apps_by_kind.setdefault(repo.routers[k].kind, []).append(k)
    # Bucket routes per mount context by its own root app so separate apps are never pooled.
    app_states: dict[tuple[str, str], dict[tuple[str, int], list]] = {}
    for rel, fn, d_rel, deco, key, method, path, extra in _py_handlers(repo):
        if deadline is not None and time.monotonic() >= deadline:
            break
        contexts = _py_contexts_with_roots(repo, key)
        router = repo.routers[key]
        if router.kind != "django":
            same_kind_apps = apps_by_kind.get(router.kind, [])
            for prefix, deps, rkey in contexts:
                full_deps = deps + extra
                state = _py_login_state(
                    repo, rel, fn, deco, method, prefix + path, full_deps, d_rel
                )
                if rkey in app_roots:
                    bkey = rkey
                elif len(same_kind_apps) == 1:
                    bkey = same_kind_apps[0]
                elif not same_kind_apps:
                    bkey = ("", router.kind)
                else:
                    bkey = rkey
                row = app_states.setdefault(bkey, {}).setdefault((rel, fn.lineno), [[], None])
                row[0].append(state)
                row[1] = row[1] or (rel, fn, deco, method, prefix + path, d_rel)
        # Reported only if every place the router is mounted leaves it unguarded.
        found = [
            _py_check(repo, rel, fn, deco, method, prefix + path, deps + extra, router, d_rel)
            for prefix, deps, _ in contexts
        ]
        if found and all(found):
            findings.append(found[0])
        # IDOR: one finding per lookup, whichever route reaches it first.
        for prefix, deps, _ in contexts[:1]:
            for f in _py_idor(repo, rel, fn, deco, method, prefix + path, deps + extra):
                if (f.sink.file, f.sink.line) not in idor_seen:
                    idor_seen.add((f.sink.file, f.sink.line))
                    findings.append(f)
            for f in _py_collection_reads(
                repo, rel, fn, deco, method, prefix + path, deps + extra, idor_seen
            ):
                pos = (f.sink.file, f.sink.line)
                if pos not in idor_seen and pos not in collection_seen:
                    collection_seen.add(pos)
                    findings.append(f)
    if deadline is None or time.monotonic() < deadline:
        for f in _py_django_class_views(repo):
            pos = (f.sink.file, f.sink.line)
            if f.rule == COLLECTION_RULE:
                if pos not in idor_seen and pos not in collection_seen:
                    collection_seen.add(pos)
                    findings.append(f)
            elif pos not in idor_seen:
                idor_seen.add(pos)
                findings.append(f)
    # A handler is open only if every place it is mounted leaves it open within its app.
    open_seen: set[tuple[str, int]] = set()
    for bkey in sorted(app_states):
        states = app_states[bkey]
        logins = sum("login" in found for found, _ in states.values())
        opened = [route for found, route in states.values() if found and set(found) == {"open"}]
        app_key = bkey if bkey in app_roots else None
        if logins >= 2 and logins >= len(opened) and not _py_auth_middleware(repo, app_key=app_key):
            for route in opened:
                ident = (route[0], route[1].lineno)
                if ident not in open_seen:
                    open_seen.add(ident)
                    findings.append(_py_open_finding(repo, *route, logins))
    if deadline is None or time.monotonic() < deadline:
        findings += _py_mcp_findings(repo)
    if deadline is None or time.monotonic() < deadline:
        findings += _py_unset_secret_findings(repo)
    return findings


def _py_router_var(expr, cls_name: str | None = None) -> str | None:
    """Router binding name for `app` (`"app"`) or `self._app` (`"<Cls>.self._app"`)."""
    if isinstance(expr, ast.Name):
        return expr.id
    if (
        isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "self"
    ):
        return f"{cls_name}.self.{expr.attr}" if cls_name else f"self.{expr.attr}"
    return None


def py_routes(
    root: Path,
    trees: dict[str, ast.Module] | None = None,
    deadline: float | None = None,
) -> list[tuple[str, int, str, str, str]]:
    """(file, def line, "fastapi" or "flask", method, full path) for each route handler
    under root, once for each place its router is mounted. The method is as _py_route
    gives it: "GET/POST" for more than one, "ANY" when not known (rowan2.stores).
    `trees`: files the caller has already parsed, by path, used instead of a second
    parse (rowan2.stores holds every file's tree, and two copies of a large repo's
    trees do not fit in memory)."""
    if deadline is not None and time.monotonic() >= deadline:
        return []
    repo = _py_repo(root, trees, with_lines=False, deadline=deadline)
    if deadline is not None and time.monotonic() >= deadline:
        return []
    out = []
    for rel, fn, _, _, key, method, path, _ in _py_handlers(repo):
        for prefix, _ in _py_contexts(repo, key, 0):
            out.append((rel, fn.lineno, repo.routers[key].kind, method, prefix + path))
    return out


def _py_handlers(repo: _PyRepo) -> list[tuple]:
    """(file, handler, registration file, registration call, router key, method, path,
    extra dependencies) for each route handler: a function under a route decorator, and
    each HTTP-method method of a Flask-RESTful or RESTX resource, registered by a
    `@ns.route(path)` class decorator or an `add_resource(Cls, path)` call (or a
    wrapper named add_..._resource). A resource's extra dependencies are its
    `decorators` and `method_decorators` lists, its bases' included."""
    out = []
    for rel in sorted(repo.route_files):
        tree = repo.trees[rel]

        def walk_routes(node: ast.AST, cls_name: str | None, _rel: str = rel) -> None:
            if isinstance(node, ast.ClassDef):
                for child in node.body:
                    walk_routes(child, node.name, _rel)
                return
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.decorator_list:
                for deco in node.decorator_list:
                    route = _py_route(repo, _rel, deco, cls_name)
                    if route is not None:
                        out.append((_rel, node, _rel, deco, *route, []))
            for child in ast.iter_child_nodes(node):
                walk_routes(child, cls_name, _rel)

        walk_routes(tree, None)
    classes = repo.class_defs
    resources = set(RESOURCE_BASES)
    while True:
        more = {
            name
            for name, found in classes.items()
            if name not in resources and any(b in resources for _, _, bases in found for b in bases)
        }
        if not more:
            break
        resources |= more
    registrations = []  # (file, call, receiver, class name, path)
    if resources & classes.keys():
        for rel in sorted(repo.resource_files):
            tree = repo.trees[rel]
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef) and node.name in resources:
                    for deco in node.decorator_list:
                        if isinstance(deco, ast.Call) and _py_name(deco.func) == "route":
                            if isinstance(deco.func, ast.Attribute) and deco.args:
                                registrations.append(
                                    (rel, deco, deco.func.value, node.name, _py_str(deco.args[0]))
                                )
                elif (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and RESOURCE_ADD.match(node.func.attr)
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in resources
                ):
                    for url in node.args[1:]:
                        if _py_str(url):
                            registrations.append(
                                (rel, node, node.func.value, node.args[0].id, _py_str(url))
                            )
    out += _py_django_views(repo)
    out += _py_starlette_routes(repo)
    for d_rel, call, receiver, name, path in registrations:
        key = _py_resource_router(repo, d_rel, receiver)
        for c_rel, cls in repo.iter_classes(name):
            extra = [(c_rel, d) for d in _py_class_decorators(repo, cls, 0)]
            for item in cls.body:
                if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                    if item.name.lower() in METHODS_PY:
                        out.append((c_rel, item, d_rel, call, key, item.name.upper(), path, extra))
    return out


def _py_django_views(repo: _PyRepo) -> list[tuple]:
    """_py_handlers' rows for Django function views: each `path(route, view)`,
    `re_path(...)` or `url(...)` in a module that imports from django, its view a
    repo function named by `views.show` or `show` (when several share the name, the one
    in the module the name was imported from, else all). Method ANY, path as written
    (an include() prefix is not added)."""
    out = []
    for rel in sorted(repo.django_files):
        tree = repo.trees[rel]
        imports = repo.imports.get(rel, {})
        if not any(t.startswith("django.") for t in imports.values()):
            continue
        key = (rel, "<urls>")
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and _py_name(node.func) in DJANGO_ROUTES):
                continue
            if len(node.args) < 2 or not _py_str(node.args[0]):
                continue
            view = node.args[1]
            if not isinstance(view, ast.Name | ast.Attribute):
                continue  # a class's as_view() or an include()
            module = imports.get(_py_name(view.value)) if isinstance(view, ast.Attribute) else None
            if module is None:
                module = imports.get(_py_name(view), "").rsplit(".", 1)[0] or None
            found = list(repo.iter_funcs(_py_name(view)))
            if module is not None:
                found = [f for f in found if repo.modules[f[0]].endswith(module)] or found
            repo.routers.setdefault(key, _PyRouter("django", "", []))
            for f_rel, fn in found:
                if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                    continue
                out.append((f_rel, fn, rel, node, key, "ANY", _py_str(node.args[0]), []))
    return out


def _py_starlette_routes(repo: _PyRepo) -> list[tuple]:
    """_py_handlers' rows for Starlette `Route(path, endpoint, methods=[...])` calls
    (including nested inside `Mount(prefix, routes=[...])`) in modules that import
    `Route` from `starlette`."""
    out = []
    has_real_app = any(r.kind == "starlette" and r.is_app for r in repo.routers.values())
    for rel in sorted(repo.starlette_files):
        tree = repo.trees[rel]
        imports = repo.imports.get(rel, {})
        route_imp = imports.get("Route", "")
        if not (
            route_imp.startswith("starlette.")
            or any(t.startswith("starlette.routing") for t in imports.values())
        ):
            continue
        app_keys = [k for k, r in repo.routers.items() if k[0] == rel and r.kind == "starlette"]
        key = app_keys[0] if app_keys else (rel, "<starlette>")
        methods_by_cls: dict[str, dict[str, ast.AST]] = {}

        def resolve_endpoint(
            endpoint,
            cls_stack: list[str],
            _rel: str = rel,
            _imports=imports,
            _methods=methods_by_cls,
        ):
            if (
                isinstance(endpoint, ast.Attribute)
                and isinstance(endpoint.value, ast.Name)
                and endpoint.value.id == "self"
                and cls_stack
            ):
                meth = _methods.get(cls_stack[-1], {}).get(endpoint.attr)
                return [(_rel, meth)] if meth is not None else []
            if isinstance(endpoint, ast.Name):
                local = _imports.get(endpoint.id, "")
                if "." in local:
                    module, orig = local.rsplit(".", 1)
                    found = list(repo.iter_funcs(orig))
                    return [f for f in found if _py_in_module(repo, f[0], module)]
                found = list(repo.iter_funcs(endpoint.id))
                if len(found) > 1:
                    return [f for f in found if f[0] == _rel] or found
                return found
            if isinstance(endpoint, ast.Attribute):
                module = _imports.get(_py_name(endpoint.value))
                found = list(repo.iter_funcs(endpoint.attr))
                if module is not None:
                    return [f for f in found if _py_in_module(repo, f[0], module)]
                return [f for f in found if f[0] == _rel] if len(found) > 1 else found
            return []

        def walk(
            node: ast.AST,
            cls_stack: list[str],
            prefix: str,
            _rel: str = rel,
            _key=key,
            _methods=methods_by_cls,
            _resolve=resolve_endpoint,
        ) -> None:
            if isinstance(node, ast.ClassDef):
                _methods[node.name] = {
                    item.name: item
                    for item in node.body
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef)
                }
                for child in ast.iter_child_nodes(node):
                    walk(child, [*cls_stack, node.name], prefix)
                return
            if isinstance(node, ast.Call):
                cname = _py_name(node.func)
                if cname == "Mount":
                    m_prefix = _py_str(node.args[0]) if node.args else _py_kwarg_str(node, "path")
                    full = (prefix + (m_prefix or "")).rstrip("/")
                    routes_arg = node.args[1] if len(node.args) >= 2 else _py_kwarg(node, "routes")
                    if routes_arg is not None:
                        walk(routes_arg, cls_stack, full)
                    return
                if cname == "Route":
                    path = _py_str(node.args[0]) if node.args else _py_kwarg_str(node, "path")
                    endpoint = node.args[1] if len(node.args) >= 2 else _py_kwarg(node, "endpoint")
                    if path and isinstance(endpoint, ast.Name | ast.Attribute):
                        methods_arg = _py_kwarg(node, "methods")
                        if methods_arg is None:
                            method = "GET"
                        elif isinstance(methods_arg, ast.List | ast.Tuple | ast.Set):
                            method = (
                                "/".join(_py_str(e).upper() for e in methods_arg.elts if _py_str(e))
                                or "ANY"
                            )
                        else:
                            method = "ANY"
                        found = _resolve(endpoint, cls_stack)
                        if found:
                            repo.routers.setdefault(
                                _key, _PyRouter("starlette", "", [], is_app=not has_real_app)
                            )
                            for f_rel, fn in found:
                                if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                                    out.append(
                                        (f_rel, fn, _rel, node, _key, method, prefix + path, [])
                                    )
                    return
            for child in ast.iter_child_nodes(node):
                walk(child, cls_stack, prefix)

        walk(tree, [], "")
    return out


def _py_resource_router(repo: _PyRepo, rel: str, receiver) -> tuple[str, str]:
    """The router a resource is registered on: a Namespace or Api built in the file or
    imported, else one standing for the receiver (a wrapper object), with no prefix."""
    if isinstance(receiver, ast.Name) and (rel, receiver.id) in repo.routers:
        return rel, receiver.id
    keys = _py_router_keys(repo, rel, receiver)
    if keys:
        return keys[0]
    key = (rel, f"<{_py_name(receiver) or 'resource'}>")
    repo.routers.setdefault(key, _PyRouter("flask", "", []))
    return key


def _py_class_decorators(repo: _PyRepo, cls: ast.ClassDef, depth: int) -> list:
    """The view decorators a resource class lists, `decorators = [login_required]` and
    `method_decorators = [...]`, with its bases' (by name, a few deep)."""
    out = []
    for item in cls.body:
        if isinstance(item, ast.Assign) and len(item.targets) == 1:
            target = item.targets[0]
            if isinstance(target, ast.Name) and target.id in ("decorators", "method_decorators"):
                if isinstance(item.value, ast.List | ast.Tuple):
                    out += list(item.value.elts)
    if depth < MAX_HELPER_DEPTH:
        for base in cls.bases:
            for _, parent in repo.iter_classes(_py_name(base)):
                out += _py_class_decorators(repo, parent, depth + 1)
    return out


def _record_py_hints(repo: _PyRepo, rel: str, data: bytes) -> None:
    if _PY_SQL_WRITE_HINT.search(data):
        repo.sql_write_files.add(rel)
    if _PY_MCP_HINT.search(data):
        repo.mcp_files.add(rel)
    if _PY_MIDDLEWARE_HINT.search(data):
        repo.middleware_files.add(rel)
    if _PY_DJANGO_HINT.search(data):
        repo.django_files.add(rel)
    if _PY_STARLETTE_HINT.search(data):
        repo.starlette_files.add(rel)
    if _PY_DRF_SETTINGS_HINT.search(data):
        repo.drf_settings_files.add(rel)
    if _PY_SECRET_HINT.search(data) and _PY_REFUSE_HINT.search(data):
        repo.secret_refuse_files.add(rel)
    if _PY_ROUTE_HINT.search(data):
        repo.route_files.add(rel)


def _py_repo(
    root: Path,
    parsed: dict[str, ast.Module] | None = None,
    *,
    with_lines: bool = True,
    deadline: float | None = None,
) -> _PyRepo:
    """The FastAPI and Flask apps under root: their routers and where each is mounted.
    When `with_lines` is false, files already in `parsed` reuse that tree without
    reading from disk, and `repo.lines` is left empty."""
    root = Path(root).resolve()
    repo = _PyRepo(
        trees=_LazyTrees(root, parsed if not with_lines else None),
        lines=_LazyLines(root) if with_lines else {},
    )
    includes = []
    candidates: list[str] = []
    if parsed is not None and not with_lines:
        raw_files = opengrep.discover(root, {"python"})[1]
        skip = opengrep.excluded(root, [f for f in raw_files if f not in parsed])
        source_files = [f for f in raw_files if f not in skip]
    else:
        source_files = opengrep.sources(root, {"python"})
    for rel in source_files:
        name = rel.rsplit("/", 1)[-1]
        # A test's app is not what is deployed.
        if name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py":
            continue
        if {"tests", "test"} & set(rel.split("/")[:-1]):
            continue
        candidates.append(rel)
    if with_lines and parsed is None:
        has_web = False
        class_files: set[str] = set()
        for rel in candidates:
            data = opengrep.read_source(root / rel, root)
            if data is None:
                continue
            _record_py_hints(repo, rel, data)
            if _PY_WEB_FILE_HINT.search(data):
                has_web = True
            if _PY_CLASS_HINT.search(data):
                class_files.add(rel)
        if has_web:
            to_parse = candidates
        elif repo.secret_refuse_files:
            to_parse = sorted(repo.secret_refuse_files | class_files)
        else:
            to_parse = []
        for rel in to_parse:
            if deadline is not None and time.monotonic() >= deadline:
                break
            data = opengrep.read_source(root / rel, root)
            if data is None:
                continue
            tree = opengrep.parse_python(data)
            if tree is None:
                continue
            repo.parsed_files.add(rel)
            repo.modules[rel] = rel.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
            _py_index(repo, rel, tree, includes)
            if rel in repo.sql_write_files:
                repo.tables |= _sql_owned_tables_in_tree(tree)
        repo.sql_write_files.clear()
        repo.mcp_files &= repo.parsed_files
        repo.middleware_files &= repo.parsed_files
        repo.django_files &= repo.parsed_files
        repo.starlette_files &= repo.parsed_files
        repo.drf_settings_files &= repo.parsed_files
        repo.secret_refuse_files &= repo.parsed_files
        repo.route_files &= repo.parsed_files
    else:
        for rel in candidates:
            if deadline is not None and time.monotonic() >= deadline:
                break
            if not with_lines and parsed and rel in parsed:
                tree = parsed[rel]
                repo.sql_write_files.add(rel)
                repo.mcp_files.add(rel)
                repo.middleware_files.add(rel)
                repo.django_files.add(rel)
                repo.starlette_files.add(rel)
                repo.drf_settings_files.add(rel)
                repo.secret_refuse_files.add(rel)
                repo.route_files.add(rel)
            else:
                data = opengrep.read_source(root / rel, root)  # bounded, no symlinks
                if data is None:
                    continue
                tree = opengrep.parse_python(data)
                if tree is None:
                    continue
                _record_py_hints(repo, rel, data)
            repo.parsed_files.add(rel)
            repo.modules[rel] = rel.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
            _py_index(repo, rel, tree, includes)
            if rel in repo.sql_write_files:
                repo.tables |= _sql_owned_tables_in_tree(tree)
    for rel, call, cls_name in includes:
        rvar = _py_router_var(call.func.value, cls_name)
        parent = (rel, rvar) if rvar is not None and (rel, rvar) in repo.routers else None
        # None when the call sets no prefix: Flask then keeps the blueprint's own.
        kw = MOUNT_CALLS[call.func.attr]
        named = any(k.arg == kw for k in call.keywords)
        prefix = _py_kwarg_str(call, kw) if named else None
        deps = [(rel, d) for d in _py_dep_list(call)]
        for child in _py_router_keys(repo, rel, call.args[0], cls_name):
            repo.mounts.setdefault(child, []).append((parent, prefix, deps))
    return repo


def _py_index(repo: _PyRepo, rel: str, tree, includes: list) -> None:
    imports = repo.imports.setdefault(rel, {})
    hooks: list[tuple[str, ast.AST]] = []
    func_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    list_vars: dict[str, list[ast.AST]] = {}
    pending_mw: list[tuple[tuple[str, str], ast.AST]] = []

    def index_node(node: ast.AST, cls_name: str | None) -> None:
        if isinstance(node, ast.Import):
            for a in node.names:
                top = a.name.split(".")[0]  # `import a.b` binds a
                imports[a.asname or top] = a.name if a.asname else top
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            for a in node.names:
                imports[a.asname or a.name] = f"{base}.{a.name}" if base else a.name
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            func_nodes.append(node)
            repo.funcs.setdefault(node.name, []).append((rel, node.lineno, node.name))
            for deco in node.decorator_list:
                rvar = (
                    _py_router_var(deco.value, cls_name)
                    if isinstance(deco, ast.Attribute)
                    else None
                )
                if (
                    isinstance(deco, ast.Attribute)
                    and deco.attr in ("before_request", "before_app_request")
                    and rvar is not None
                ):
                    hooks.append((rvar, ast.Name(id=node.name, lineno=node.lineno, col_offset=0)))
        elif isinstance(node, ast.ClassDef):
            bases = tuple(
                _py_name(_unsubscript(b)) for b in node.bases if _py_name(_unsubscript(b))
            )
            repo.class_defs.setdefault(node.name, []).append((rel, node.lineno, bases))
            if any(
                isinstance(d, ast.Call)
                and _py_name(d.func) == "route"
                and isinstance(d.func, ast.Attribute)
                and d.args
                for d in node.decorator_list
            ):
                repo.resource_files.add(rel)
            for item in node.body:
                if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                    repo.method_class[(rel, item.lineno)] = node.name
                    if item.name == "__call__":
                        repo.funcs.setdefault(node.name, []).append((rel, item.lineno, item.name))
                elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    if item.value is None:
                        repo.field_required.add(item.target.id)
                    else:
                        dval = _py_field_default(item.value)
                        is_empty = isinstance(dval, ast.Constant) and dval.value in ("", None)
                        repo.field_all_empty[item.target.id] = (
                            repo.field_all_empty.get(item.target.id, True) and is_empty
                        )
                elif isinstance(item, ast.Assign):
                    dval = _py_field_default(item.value)
                    is_empty = isinstance(dval, ast.Constant) and dval.value in ("", None)
                    for t in item.targets:
                        if isinstance(t, ast.Name):
                            repo.field_all_empty[t.id] = (
                                repo.field_all_empty.get(t.id, True) and is_empty
                            )
            info = _py_model(node)
            if info is not None:
                repo.model_info[node.name] = info
            for child in node.body:
                index_node(child, node.name)
            return
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in MOUNT_CALLS and node.args:
                includes.append((rel, node, cls_name))
            elif (
                RESOURCE_ADD.match(node.func.attr)
                and node.args
                and isinstance(node.args[0], ast.Name)
            ):
                repo.resource_files.add(rel)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1) or (
            isinstance(node, ast.AnnAssign) and node.value is not None
        ):
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            value = node.value
            if isinstance(target, ast.Name) and isinstance(value, ast.List | ast.Tuple):
                list_vars[target.id] = list(value.elts)
            rvar = _py_router_var(target, cls_name)
            if rvar is not None:
                if _py_mcp_app(value):
                    repo.mcp_app_files.add(rel)
                ctor = _py_name(value.func) if isinstance(value, ast.Call) else ""
                if ctor in ROUTERS:
                    deps = [(rel, d) for d in _py_dep_list(value)]
                    prefix = _py_kwarg_str(value, "prefix", "url_prefix", "path")
                    if ctor == "Namespace":
                        name = _py_str(value.args[0]) if value.args else ""
                        prefix = (prefix or "/" + name).rstrip("/")
                    repo.routers[(rel, rvar)] = _PyRouter(
                        ROUTERS[ctor], prefix, deps, is_app=(ctor in APP_ROUTERS)
                    )
                    mw_arg = _py_kwarg(value, "middleware") if isinstance(value, ast.Call) else None
                    if mw_arg is not None:
                        pending_mw.append(((rel, rvar), mw_arg))
        for child in ast.iter_child_nodes(node):
            index_node(child, cls_name)

    index_node(tree, None)

    for rkey, mw_arg in pending_mw:
        elts = (
            list(mw_arg.elts)
            if isinstance(mw_arg, ast.List | ast.Tuple)
            else list_vars.get(mw_arg.id, [])
            if isinstance(mw_arg, ast.Name)
            else []
        )
        for e in elts:
            if isinstance(e, ast.Call) and _py_name(e.func) == "Middleware":
                cls_expr = e.args[0] if e.args else _py_kwarg(e, "cls")
                if cls_expr is not None:
                    repo.routers[rkey].mw_exprs.append((rel, cls_expr))

    for node in tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
            continue
        if not isinstance(node.targets[0], ast.Name):
            continue
        var = node.targets[0].id
        if isinstance(node.value, ast.Call) and _py_name(node.value.func) not in ROUTERS:
            repo.instances.setdefault(var, []).append(_py_name(node.value.func))
        if isinstance(node.value, ast.Subscript) and _py_name(node.value.value) == "Annotated":
            repo.type_aliases[var] = node.value
        for d in ast.walk(node.value):
            target = _py_depends(d)
            if target is not None:
                repo.aliases.setdefault(var, []).append((rel, target))
    # Flask's before_request hooks run ahead of every route of their blueprint.
    for router_var, hook in hooks:
        if (rel, router_var) in repo.routers:
            repo.routers[(rel, router_var)].deps.append((rel, hook))
    # Precompute gate flags and callees after repo.imports[rel] is complete so
    # _py_calls_gate avoids re-parsing files during route analysis.
    for fn in func_nodes:
        key = (rel, fn.lineno)
        repo.func_gate[key] = (
            _py_has_gate(repo, rel, fn, False),
            _py_has_gate(repo, rel, fn, True),
        )
        callees: dict[str, None] = {}
        for sub in ast.walk(fn):
            if isinstance(sub, ast.Call):
                cname = _py_name(sub.func)
                if cname:
                    callees.setdefault(cname, None)
        repo.func_callees[key] = tuple(callees)


def _py_router_keys(
    repo: _PyRepo, rel: str, expr, cls_name: str | None = None
) -> list[tuple[str, str]]:
    """The routers an include_router() argument names: a local one, `admin.router` with
    admin an imported module, a router imported by name, or the router a function call
    returns (`get_items_router()`)."""
    if isinstance(expr, ast.Call):
        return _py_factory_routers(repo, rel, expr.func)
    rvar = _py_router_var(expr, cls_name)
    if rvar is not None and (rel, rvar) in repo.routers:
        return [(rel, rvar)]
    if isinstance(expr, ast.Name):
        target = repo.imports.get(rel, {}).get(expr.id)
        if target is None or "." not in target:
            return []
        module, var = target.rsplit(".", 1)
    elif isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        module = repo.imports.get(rel, {}).get(expr.value.id)
        var = expr.attr
        if module is None:
            return []
    else:
        return []
    return _py_router_in(repo, module, var, 0)


def _py_imported(repo: _PyRepo, rel: str, name: str) -> tuple[str, str] | None:
    """(module, original name) of a name imported by `from module import name`."""
    target = repo.imports.get(rel, {}).get(name, "")
    if "." not in target:
        return None
    module, original = target.rsplit(".", 1)
    return module, original


def _py_in_module(repo: _PyRepo, f_rel: str, module: str) -> bool:
    """Whether a file is the module, inside it (a package re-exporting it), or the module
    a relative import names (`from .routers import x` gives `routers`)."""
    return f".{module}." in f".{repo.modules[f_rel]}."


def _py_factory_routers(repo: _PyRepo, rel: str, func) -> list[tuple[str, str]]:
    """The routers a called function returns (`return router`, a router it built): the
    function of that name in this file, or in the module (or package) it is imported from."""
    name = _py_name(func)
    imports = repo.imports.get(rel, {})
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        module = imports.get(func.value.id)
    elif name in imports:
        imported = _py_imported(repo, rel, name)
        if imported is None:
            return []
        module, name = imported  # its own name, not an `as` alias
    else:
        module = repo.modules.get(rel)
    if module is None:
        return []
    out = []
    for f_rel, fn in repo.iter_funcs(name):
        if not _py_in_module(repo, f_rel, module):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
                key = (f_rel, node.value.id)
                if key in repo.routers and key not in out:
                    out.append(key)
    return out


def _py_router_in(repo: _PyRepo, module: str, var: str, depth: int) -> list[tuple[str, str]]:
    """The router `var` of `module`, following a package that only re-exports it
    (`from pkg.v1.validate import router as validate_router` in pkg/v1/__init__.py)."""
    files = [f for f, m in repo.modules.items() if m == module or m.endswith("." + module)]
    found = [(f, var) for f in files if (f, var) in repo.routers]
    if found or depth >= MAX_HELPER_DEPTH:
        return found
    for f in files:
        target = repo.imports.get(f, {}).get(var)
        if target is not None and "." in target:
            inner, name = target.rsplit(".", 1)
            found += _py_router_in(repo, inner, name, depth + 1)
    return found


def _py_contexts(repo: _PyRepo, key, depth: int) -> list[tuple[str, list]]:
    """Each (path prefix, dependencies) a router's routes get, one per way it is mounted."""
    return [(p, d) for p, d, _ in _py_contexts_with_roots(repo, key, depth)]


def _py_contexts_with_roots(
    repo: _PyRepo, key, depth: int = 0, seen: frozenset = frozenset()
) -> list[tuple[str, list, tuple[str, str]]]:
    """Each (path prefix, dependencies, root_router_key) a router's routes get, one per
    mount chain, cycle-safe."""
    router = repo.routers[key]
    mounts = repo.mounts.get(key, [])
    if not mounts or key in seen or depth >= MAX_HELPER_DEPTH * 2:
        return [(router.prefix, list(router.deps), key)]
    next_seen = seen | {key}
    out = []
    for parent, prefix, deps in mounts:
        outer = (
            _py_contexts_with_roots(repo, parent, depth + 1, next_seen)
            if parent is not None
            else [("", [], key)]
        )
        if router.kind == "flask" and prefix is not None:
            own = prefix  # Flask: register_blueprint(url_prefix=) replaces the blueprint's
        else:
            own = (prefix or "") + router.prefix  # FastAPI: include_router(prefix=) prepends
        for p_prefix, p_deps, rkey in outer:
            out.append((p_prefix + own, p_deps + deps + router.deps, rkey))
    return out


def _py_route(repo: _PyRepo, rel: str, deco, cls_name: str | None = None):
    """(router key, method, path) for a `@router.post("/p")` or `@self._app.route("/p")`
    decorator, else None."""
    if not (isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)):
        return None
    if deco.func.attr not in PY_METHODS:
        return None
    rvar = _py_router_var(deco.func.value, cls_name)
    if rvar is None:
        return None
    key = (rel, rvar)
    if key not in repo.routers:
        # `from app.main import bp`: a router made in another module.
        keys = _py_router_keys(repo, rel, deco.func.value, cls_name)
        if not keys:
            return None
        key = keys[0]
    path = deco.args[0] if deco.args else None
    path = _py_str(path) if path is not None else _py_kwarg_str(deco, "path", "rule")
    method = deco.func.attr.upper()
    if method in ("ROUTE", "API_ROUTE"):
        methods = next((k.value for k in deco.keywords if k.arg == "methods"), None)
        if methods is None:
            method = "GET"
        elif isinstance(methods, ast.List | ast.Tuple | ast.Set):
            method = "/".join(_py_str(e).upper() for e in methods.elts if _py_str(e)) or "ANY"
        else:
            method = "ANY"  # a variable: not known here
    return key, method, path


def _py_check(repo, rel, fn, deco, method, path, ctx_deps, router, d_rel=None) -> Finding | None:
    d_rel = d_rel or rel
    segments = [s.lstrip("_").lower() for s in path.split("/") if s and s[0] not in "{<"]
    marked = any(s.startswith(("admin", "internal")) for s in segments)
    comments = [
        repo.lines[d_rel][deco.lineno - 1].partition("#")[2],
        repo.lines[rel][fn.lineno - 1].partition("#")[2],
    ]
    if not marked and not any(MARK_COMMENT.search(c) for c in comments):
        return None
    deps = _py_route_deps(repo, rel, fn, deco, ctx_deps, d_rel)
    gated, login = _py_follow(repo, deps, 0, set())
    if gated or login is None or _py_has_gate(repo, rel, fn):
        return None
    if not _py_reads_input(repo, fn, router.kind, path):
        return None

    l_rel, l_expr = login
    name = _py_name(l_expr)
    flow = [
        FlowStep(
            file=l_rel,
            line=l_expr.lineno,
            snippet=repo.lines[l_rel][l_expr.lineno - 1].strip(),
            kind=StepKind.propagate,
            note=f"the route's only check: {name} (login, no role)",
        ),
        FlowStep(
            file=rel,
            line=fn.lineno,
            snippet=repo.lines[rel][fn.lineno - 1].strip(),
            kind=StepKind.propagate,
            note="handler reads request input and checks no role or permission",
        ),
        FlowStep(
            file=d_rel,
            line=deco.lineno,
            snippet=repo.lines[d_rel][deco.lineno - 1].strip(),
            kind=StepKind.sink,
            note=f"{method} {path} is marked admin or internal",
        ),
    ]
    return Finding(
        rule=PY_RULE,
        cwe="CWE-862",
        base_severity=Severity.medium,
        evidence_tier=EvidenceTier.pattern_only,
        flow=flow,
        message=(
            f"{method} {path} is marked admin or internal but any logged-in user can "
            f"call it: its only dependency check is {name} and the handler {fn.name} "
            "checks no role or permission."
        ),
    )


def _py_route_deps(repo, rel, fn, deco, ctx_deps, d_rel) -> list:
    """What a route depends on: its mount's, its decorator's and its parameters'."""
    deps = ctx_deps + [(d_rel, d) for d in _py_dep_list(deco)] + _py_param_deps(repo, rel, fn)
    # Flask's guards are decorators on the view: @login_required, @admin_required.
    return deps + [
        (rel, d) for d in fn.decorator_list if d is not deco and _py_route(repo, rel, d) is None
    ]


def _py_login_state(repo, rel, fn, deco, method, path, ctx_deps, d_rel) -> str | None:
    """ "login" when the route has a login or a gate, "open" when nothing in its chain or
    handler may be an auth check, None when it is public by intent, a preflight/HEAD
    route, or not known."""
    if method != "ANY" and set(method.split("/")) <= {"OPTIONS", "HEAD"}:
        return None
    segments = [s for s in path.split("/") if s and s[0] not in "{<"]
    if not segments or any(PUBLIC_SEGMENT.match(s) for s in segments):
        return None
    if (
        method != "ANY"
        and set(method.split("/")) <= {"GET", "HEAD", "OPTIONS"}
        and any(PUBLIC_READ_SEGMENT.match(s) for s in segments)
    ):
        return None
    deps = _py_route_deps(repo, rel, fn, deco, ctx_deps, d_rel or rel)
    gated, login = _py_follow(repo, deps, 0, set())
    if gated or login is not None:
        return "login"
    names = [_py_name(e) for _, e in deps]
    if any(AUTH_WORD.search(n) for n in names) or _py_mentions_auth(fn):
        return None
    # A dependency or hook may check auth in its body under any name.
    if any(_py_mentions_auth(f) for n in names for _, f in repo.iter_funcs(n)):
        return None
    return "open"


def _py_mentions_auth(fn) -> bool:
    """Whether a function's parameters or body name something AUTH_WORD matches."""
    nodes = [*fn.args.args, *fn.args.kwonlyargs, *fn.body]
    for node in (n for top in nodes for n in ast.walk(top)):
        text = (
            node.arg if isinstance(node, ast.arg)
            else node.id if isinstance(node, ast.Name)
            else node.attr if isinstance(node, ast.Attribute)
            else node.value if isinstance(node, ast.Constant) and isinstance(node.value, str)
            else ""
        )  # fmt: skip
        if AUTH_WORD.search(text):
            return True
    return False


NON_AUTH_MIDDLEWARE = frozenset(["SessionMiddleware", "AuthenticationMiddleware"])


def _py_auth_middleware(
    repo: _PyRepo, refusing: bool = False, app_key: tuple[str, str] | None = None
) -> bool:
    """Whether an app adds an auth-named middleware, or an @app.middleware function that
    mentions auth: its routes are then guarded outside their chains. With refusing, only
    a middleware that refuses requests counts (_py_refusing_middleware). When `app_key`
    is given and the repo defines multiple apps, only middleware registered on that app
    (or via `Starlette(..., middleware=[...])`) counts."""

    def matches_mw(expr: ast.AST) -> bool:
        mw_name = _py_name(expr)
        if refusing:
            return bool(_py_refusing_middleware(repo, expr))
        return mw_name not in NON_AUTH_MIDDLEWARE and bool(AUTH_WORD.search(mw_name))

    if app_key is not None and app_key in repo.routers:
        for _, expr in repo.routers[app_key].mw_exprs:
            if matches_mw(expr):
                return True
    multi_app = app_key is not None and sum(1 for r in repo.routers.values() if r.is_app) >= 2
    for rel in sorted(repo.middleware_files):
        tree = repo.trees[rel]
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _py_name(node.func) in (
                "add_middleware",
                "Middleware",
            ):
                cls_expr = node.args[0] if node.args else _py_kwarg(node, "cls")
                if cls_expr is None:
                    continue
                if (
                    multi_app
                    and isinstance(node.func, ast.Attribute)
                    and _py_name(node.func) == "add_middleware"
                ):
                    targets = _py_router_keys(repo, rel, node.func.value)
                    if app_key not in targets:
                        continue
                elif multi_app and _py_name(node.func) == "Middleware":
                    # Tracked per app on `_PyRouter.mw_exprs`.
                    continue
                if matches_mw(cls_expr):
                    return True
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                mw_decos = [
                    d
                    for d in node.decorator_list
                    if isinstance(d, ast.Call) and _py_name(d.func) == "middleware"
                ]
                if not mw_decos or not _py_mentions_auth(node):
                    continue
                if multi_app:
                    if any(
                        isinstance(d.func, ast.Attribute)
                        and app_key in _py_router_keys(repo, rel, d.func.value)
                        for d in mw_decos
                    ):
                        return True
                else:
                    return True
    return False


def _py_open_finding(repo, rel, fn, deco, method, path, d_rel, logins: int) -> Finding:
    d_rel = d_rel or rel
    return Finding(
        rule=AUTHN_RULE,
        cwe="CWE-306",
        base_severity=Severity.medium,
        evidence_tier=EvidenceTier.pattern_only,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(
                file=rel,
                line=fn.lineno,
                snippet=repo.lines[rel][fn.lineno - 1].strip(),
                kind=StepKind.source,
                note="handler takes requests with no login dependency or check",
            ),
            FlowStep(
                file=d_rel,
                line=deco.lineno,
                snippet=repo.lines[d_rel][deco.lineno - 1].strip(),
                kind=StepKind.sink,
                note=f"{method} {path} requires no login",
            ),
        ],
        message=(
            f"{method} {path} requires no login, while {logins} other routes of this app "
            f"do. Anyone who can reach the app can call {fn.name}. If it is not meant to be "
            "public, add the login the other routes use."
        ),
    )


MCP_HTTP_RULE = "py-mcp-http-without-auth"
MCP_ROUTE_RULE = "py-mcp-custom-route-without-auth"
# FastMCP constructor arguments that put the server behind auth (MCP SDK and fastmcp).
MCP_AUTH_ARGS = frozenset(["auth", "token_verifier", "auth_server_provider"])
MCP_HTTP_TRANSPORTS = frozenset(["http", "streamable-http", "streamable_http", "sse"])
MCP_RUNS = {"run": "stdio", "run_async": "stdio", "run_http_async": "http"}  # default transport
MCP_HTTP_APPS = frozenset(["http_app", "streamable_http_app", "sse_app"])
# The MCP SDK's transports for a low-level `mcp.server.Server` wired into an app by hand.
MCP_TRANSPORTS = frozenset(["SseServerTransport", "StreamableHTTPSessionManager"])
LOOPBACK = frozenset(["127.0.0.1", "localhost", "::1"])
WRITE_METHODS = frozenset(["POST", "PUT", "PATCH", "DELETE"])
# Starlette's AuthenticationMiddleware sets request.user and lets every request through;
# routes refuse a caller only through @requires or a check of their own.
IDENTIFY_ONLY = frozenset(["AuthenticationMiddleware"])
DENY_NAME = re.compile(r"(?i)unauthori[sz]ed|forbidden")
# Names a handler's own check reads: AUTH_WORD without session, access and role, which
# MCP transport handlers name for other reasons (`session_id`, `session_manager`).
CHECK_WORD = re.compile(
    r"(?i)auth|jwt|token|login|api_?key|credential|password|secret|signature|bearer"
    r"|permission|verify|current_?user"
)


def _iter_scoped_nodes(tree: ast.AST):
    """Yield `(node, cls_name, scope)` in pre-order across `tree`, tracking enclosing
    class and function scopes without nested closures."""
    stack: list[tuple[ast.AST, str | None, ast.AST | None]] = [(tree, None, None)]
    while stack:
        node, cls_name, scope = stack.pop()
        yield node, cls_name, scope
        next_cls = node.name if isinstance(node, ast.ClassDef) else cls_name
        next_scope = (
            None
            if isinstance(node, ast.ClassDef)
            else node
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
            else scope
        )
        children = list(ast.iter_child_nodes(node))
        for child in reversed(children):
            stack.append((child, next_cls, next_scope))


def _py_mcp_findings(repo: _PyRepo) -> list[Finding]:
    """FastMCP servers (MCP SDK or fastmcp) served over HTTP on a literal non-loopback
    host with no auth argument (MCP_HTTP_RULE), and their custom write routes, which the
    server's auth never covers, whose handler shows no auth check (MCP_ROUTE_RULE). Both
    libraries bind 127.0.0.1 unless told otherwise; a host read from config is reported
    only by its literal default (`os.getenv("HOST", "0.0.0.0")`), also through a config
    object's attribute (_py_config_value) or an enclosing function parameter default.
    Auth left None unless a branch sets it ships off. Both plain variables and
    class-scoped `self.<attr> = FastMCP(...)` servers are tracked. A custom route counts
    on any receiver, as a decorator or a call (`x.custom_route(path, methods)(handler)`),
    when its handler is a function found by name or through a dict table. Low-level
    servers wired by hand are in _py_mcp_lowlevel_findings. An app with a middleware that
    refuses requests is skipped (_py_refusing_middleware)."""
    if not repo.mcp_files:
        return []
    servers: dict[tuple[str, str], ast.Call] = {}  # (file, var or Cls.self.attr) -> FastMCP(...)
    server_scopes: dict[tuple[str, str], ast.AST | None] = {}
    for rel in sorted(repo.mcp_files):
        for node, cls_name, scope in _iter_scoped_nodes(repo.trees[rel]):
            target, value = _assign_target_value(node)
            if (
                target is not None
                and isinstance(value, ast.Call)
                and _py_name(value.func) == "FastMCP"
            ):
                var = _py_router_var(target, cls_name)
                if var is not None and (isinstance(target, ast.Name) or cls_name is not None):
                    servers[(rel, var)] = value
                    server_scopes[(rel, var)] = scope
    if _py_auth_middleware(repo, refusing=True):
        return []
    findings = _py_mcp_lowlevel_findings(repo)
    server_vars = {var for _, var in servers if ".self." not in var}
    owner_classes = {var.split(".self.", 1)[0] for _, var in servers if ".self." in var}
    sub_class_files: set[str] = set()
    if owner_classes:
        for cname, defs in repo.class_defs.items():
            if _py_with_bases(repo, {cname}) & owner_classes:
                sub_class_files.update(c_rel for c_rel, _, _ in defs)
    serve_files = (
        sorted(repo.mcp_files)
        if not servers
        else [
            rel
            for rel in sorted(repo.parsed_files)
            if rel in repo.mcp_files
            or rel in repo.mcp_app_files
            or rel in sub_class_files
            or any(t.rsplit(".", 1)[-1] in server_vars for t in repo.imports.get(rel, {}).values())
        ]
    )
    for rel in serve_files:
        scoped = list(_iter_scoped_nodes(repo.trees[rel]))
        apps: dict[str, ast.Call] = {}  # var or Cls.self.attr -> http_app call
        for node, cls_name, _ in scoped:
            target, value = _assign_target_value(node)
            if target is not None and _py_mcp_app(value):
                var = _py_router_var(target, cls_name)
                if var is not None and (isinstance(target, ast.Name) or cls_name is not None):
                    apps[var] = value
        for node, cls_name, scope in scoped:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                for deco in node.decorator_list:
                    if _py_custom_route(deco):
                        f = _py_mcp_route_finding(repo, rel, deco, rel, node)
                        if f is not None:
                            findings.append(f)
            elif isinstance(node, ast.Call):
                served = (
                    _py_mcp_served(repo, servers, server_scopes, rel, node, apps, cls_name, scope)
                    if servers
                    else None
                )
                if served is not None:
                    key, host = served
                    findings.append(_py_mcp_http_finding(repo, servers, key, rel, node, host))
                # `x.custom_route(path, methods)(handler)`
                if _py_custom_route(node.func) and node.args:
                    handler = _py_handler_fn(repo, rel, node.args[0])
                    if handler is not None:
                        f = _py_mcp_route_finding(repo, rel, node.func, *handler)
                        if f is not None:
                            findings.append(f)
    return findings


def _py_custom_route(node) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "custom_route"
    )


def _py_mcp_lowlevel_findings(repo: _PyRepo) -> list[Finding]:
    """A low-level MCP server wired into a Starlette app by hand (MCP_TRANSPORTS) and
    served by `uvicorn.run(app, host=...)` or `uvicorn.Config(app, host=...)` on a
    non-loopback host, with no auth: no route wrapped in an auth-named call such as the
    SDK's RequireAuthMiddleware, and no route handler that checks auth. The app and the
    host may be local names bound once in the serving function or at the top of the
    file; the host ships with its literal default, as in _py_mcp_served."""
    findings = []
    for rel in sorted(repo.mcp_files):
        tree = repo.trees[rel]
        transports = [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and _py_name(n.func) in MCP_TRANSPORTS
        ]
        if not transports:
            continue
        for call in ast.walk(tree):
            if not (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and call.func.attr in ("run", "Config")
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id == "uvicorn"
                and call.args
            ):
                continue
            scope = _py_scope(tree, call)
            # The transport built in the serving function, else at the top of the file.
            near = [t for t in transports if _py_scope(tree, t) in (scope, None)]
            if not near:
                continue
            transport = min(near, key=lambda n: (_py_scope(tree, n) is None, n.lineno))
            app = _py_local_value(tree, scope, call.args[0])
            if not (isinstance(app, ast.Call) and _py_name(app.func) == "Starlette"):
                continue
            host = _py_local_value(tree, scope, _py_kwarg(call, "host"))
            host = _py_shipped_str(_py_config_value(repo, rel, host))
            if host is None or host in LOOPBACK:
                continue
            routes = _py_local_value(tree, scope, _py_kwarg(app, "routes"))
            if _py_routes_check_auth(repo, rel, routes):
                continue
            findings.append(_py_mcp_lowlevel_finding(repo, rel, transport, call, host))
    return findings


def _py_scope(tree, node):
    """The innermost function holding node, or None at the top of the file."""
    holders = [
        f
        for f in ast.walk(tree)
        if isinstance(f, ast.FunctionDef | ast.AsyncFunctionDef)
        and any(n is node for n in ast.walk(f))
    ]
    return max(holders, key=lambda f: f.lineno) if holders else None


def _py_local_value(tree, scope, expr):
    """What a plain name is bound to: for a parameter of scope, its default when never
    reassigned in scope (None when reassigned or when the parameter has no default,
    since the caller or branch chooses it); otherwise a single local assignment in
    scope, else a single top-level module binding. Any other expression is returned as
    it is."""
    if not isinstance(expr, ast.Name):
        return expr
    if scope is not None:
        local = _py_bindings(scope, expr.id)
        for arg, default in _py_params(scope):
            if arg.arg == expr.id:
                return None if local else default
        if local:
            return local[0] if len(local) == 1 else None
    values = _py_top_bindings(tree, expr.id)
    return values[0] if len(values) == 1 else None


def _py_routes_check_auth(repo: _PyRepo, rel: str, routes) -> bool:
    """Whether a Starlette routes list wraps a route in a refusing call
    (`RequireAuthMiddleware(handler, ...)`), or a route's handler, a function in this
    file, checks auth (_py_checks_auth)."""
    for node in ast.walk(routes) if routes is not None else ():
        if not isinstance(node, ast.Call):
            continue
        if _py_refusing_middleware(repo, node.func):
            return True
        target = _py_kwarg(node, "endpoint") or _py_kwarg(node, "app")
        if target is None and len(node.args) > 1:
            target = node.args[1]
        if isinstance(target, ast.Name) and any(
            f_rel == rel and _py_checks_auth(fn) for f_rel, fn in repo.iter_funcs(target.id)
        ):
            return True
    return False


def _py_checks_auth(fn) -> bool:
    """Whether a handler tests something auth-named
    (`if request.headers.get("Authorization") != ...`), calls an auth-named function
    (`verify_token(request)`), or answers 401 or 403, by CHECK_WORD. Narrower than
    _py_mentions_auth: a name merely used (`session_manager.handle_request(...)`), or a
    session test (`if session_id is None`), is not a check."""
    for node in ast.walk(fn):
        if isinstance(node, ast.If | ast.IfExp | ast.Assert):
            for n in ast.walk(node.test):
                text = n.value if isinstance(n, ast.Constant) else _py_name(n)
                if isinstance(text, str) and CHECK_WORD.search(text):
                    return True
        if isinstance(node, ast.Call) and CHECK_WORD.search(_py_name(node.func)):
            return True
    return _py_refuses(fn)


def _py_refusing_middleware(repo: _PyRepo, expr) -> bool:
    """Whether the middleware expr names refuses requests: a class in the repo, however
    named, whose code answers 401 or 403, or an auth-named one other than Starlette's
    AuthenticationMiddleware (IDENTIFY_ONLY, when the repo defines no class of that
    name)."""
    name = _py_name(expr)
    classes = list(repo.iter_classes(name))
    if any(_py_refuses(cls) for _, cls in classes):
        return True
    if name in IDENTIFY_ONLY and not classes:
        return False
    return bool(AUTH_WORD.search(name))


def _py_refuses(node) -> bool:
    """Whether code under node answers 401 or 403: the number, or a name such as
    HTTP_403_FORBIDDEN or HTTPUnauthorized."""
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and type(n.value) is int and n.value in (401, 403):
            return True
        if isinstance(n, ast.Name | ast.Attribute) and DENY_NAME.search(_py_name(n)):
            return True
    return False


def _py_mcp_lowlevel_finding(repo, rel, transport, call, host: str) -> Finding:
    kind = _py_name(transport.func)
    return Finding(
        rule=MCP_HTTP_RULE,
        cwe="CWE-306",
        base_severity=Severity.medium,
        evidence_tier=EvidenceTier.pattern_only,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(
                file=rel,
                line=transport.lineno,
                snippet=repo.lines[rel][transport.lineno - 1].strip(),
                kind=StepKind.source,
                note=f"MCP server wired by hand through {kind}, with no auth",
            ),
            FlowStep(
                file=rel,
                line=call.lineno,
                snippet=repo.lines[rel][call.lineno - 1].strip(),
                kind=StepKind.sink,
                note=f"served over HTTP on {host}",
            ),
        ],
        message=(
            f"An MCP server is served over HTTP on {host} through {kind} with no auth: "
            "anyone who can reach that address can list and call every tool. Wrap the MCP "
            "routes in RequireAuthMiddleware or check a token in their handlers, or bind "
            "to 127.0.0.1 if it is meant to be local."
        ),
    )


def _py_handler_fn(repo: _PyRepo, rel: str, expr):
    """(file, function) a handler name refers to: defined in this file, or imported. A
    table entry `T["k"]` is followed through the dict T names (_py_table_handler)."""
    if isinstance(expr, ast.Subscript):
        return _py_table_handler(repo, rel, expr)
    if not isinstance(expr, ast.Name):
        return None
    for f_rel, fn in repo.iter_funcs(expr.id):
        if f_rel == rel:
            return f_rel, fn
    imported = _py_imported(repo, rel, expr.id)
    if imported is None:
        return None
    module, name = imported
    return next(
        ((f, fn) for f, fn in repo.iter_funcs(name) if _py_in_module(repo, f, module)), None
    )


def _py_table_handler(repo: _PyRepo, rel: str, expr: ast.Subscript):
    """(file, function) for `T["k"]`, where T is bound in this file to a dict literal, or
    to a call of a repo function that returns one (`handlers = build_handlers()`), and the
    dict maps "k" to a function. T is looked up in the innermost function holding the
    expression, else at the top of the file. None unless every binding of T agrees."""
    key = expr.slice
    if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
        return None
    if not isinstance(expr.value, ast.Name):
        return None
    tree = repo.trees[rel]
    holders = [
        f
        for f in ast.walk(tree)
        if isinstance(f, ast.FunctionDef | ast.AsyncFunctionDef)
        and any(n is expr for n in ast.walk(f))
    ]
    scope = max(holders, key=lambda f: f.lineno) if holders else None
    values = _py_bindings(scope, expr.value.id) if scope else []
    found = set()
    for value in values or _py_top_bindings(tree, expr.value.id):
        if isinstance(value, ast.Dict):
            found.add(_py_dict_fn(repo, rel, None, value, key.value))
        elif isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            factory = _py_handler_fn(repo, rel, value.func)
            if factory is None:
                found.add(None)
                continue
            f_rel, fn = factory
            returned = _py_returns(fn)
            for r in returned:
                tables = [r] if isinstance(r, ast.Dict) else []
                if isinstance(r, ast.Name):
                    tables = [v for v in _py_bindings(fn, r.id) if isinstance(v, ast.Dict)]
                for t in tables:
                    found.add(_py_dict_fn(repo, f_rel, fn, t, key.value))
            if not returned:
                found.add(None)
        else:
            found.add(None)
    if len(found) != 1:
        return None
    return found.pop()


def _py_bindings(scope, name: str) -> list:
    """The values assigned to a plain name in a function's own body (`x = v`,
    `x: T = v`), not in the functions nested in it."""
    return [v for n in _py_own_nodes(scope) if (v := _py_bound(n, name)) is not None]


def _py_returns(fn) -> list:
    """The values a function itself returns, not those of functions nested in it."""
    return [n.value for n in _py_own_nodes(fn) if isinstance(n, ast.Return) and n.value]


def _py_own_nodes(fn):
    """The nodes of a function's body, without descending into nested functions,
    lambdas or classes."""
    stack = list(fn.body)
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda | ast.ClassDef):
            stack.extend(ast.iter_child_nodes(node))


def _py_bound(node, name: str):
    """The value a statement assigns to name, or None."""
    if isinstance(node, ast.Assign):
        targets = node.targets
    elif isinstance(node, ast.AnnAssign):
        targets = [node.target]
    else:
        return None
    hit = any(isinstance(t, ast.Name) and t.id == name for t in targets)
    return node.value if hit else None


def _py_dict_fn(repo: _PyRepo, rel: str, scope, table: ast.Dict, key: str):
    """(file, function) the dict literal maps key to: a function nested in scope (the
    factory that built the table), else one found by name. None when absent."""
    for k, v in zip(table.keys, table.values, strict=True):
        if isinstance(k, ast.Constant) and k.value == key and isinstance(v, ast.Name):
            if scope is not None:
                for n in ast.walk(scope):
                    if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.name == v.id:
                        return rel, n
            return _py_handler_fn(repo, rel, v)
    return None


def _py_mcp_app(node) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and (node.func.attr in MCP_HTTP_APPS)
    )


def _py_mcp_server(repo: _PyRepo, servers: dict, rel: str, expr, cls_name: str | None = None):
    """The FastMCP server key an expression names: local, `self.<attr>` on the
    enclosing class (or an inherited base class), or imported by name."""
    if (
        cls_name is not None
        and isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "self"
    ):
        direct = (rel, _py_router_var(expr, cls_name))
        if direct in servers:
            return direct
        for base in _py_base_chain(repo, cls_name):
            want = f"{base}.self.{expr.attr}"
            for key in sorted(servers):
                if key[1] == want:
                    return key
        return None
    if not isinstance(expr, ast.Name):
        return None
    if (rel, expr.id) in servers:
        return (rel, expr.id)
    imported = _py_imported(repo, rel, expr.id)
    if imported is None:
        return None
    module, var = imported
    return next((k for k in servers if k[1] == var and _py_in_module(repo, k[0], module)), None)


def _py_mcp_served(
    repo: _PyRepo,
    servers: dict,
    server_scopes: dict,
    rel: str,
    call: ast.Call,
    apps: dict,
    cls_name: str | None = None,
    scope: ast.AST | None = None,
):
    """(server key, host) when this call serves an unauthenticated FastMCP server over
    HTTP on a literal non-loopback host, else None."""
    func = call.func
    if not isinstance(func, ast.Attribute):
        return None
    host_rel = rel  # the file the host expression is written in
    host_scope = scope
    if func.attr == "run" and isinstance(func.value, ast.Name) and func.value.id == "uvicorn":
        app = call.args[0] if call.args else None
        app_var = _py_router_var(app, cls_name) if app is not None else None
        if app_var is not None and (isinstance(app, ast.Name) or cls_name is not None):
            app = apps.get(app_var)
        if not _py_mcp_app(app):
            return None
        middleware = _py_kwarg(app, "middleware")
        if middleware is not None and any(
            AUTH_WORD.search(_py_name(n)) for n in ast.walk(middleware)
        ):
            return None
        key = _py_mcp_server(repo, servers, rel, app.func.value, cls_name)
        if key is None:
            return None
        host = _py_kwarg(call, "host")
    elif func.attr in MCP_RUNS:
        key = _py_mcp_server(repo, servers, rel, func.value, cls_name)
        if key is None:
            return None
        given = _py_kwarg(call, "transport") or (call.args[0] if call.args else None)
        if given is not None:
            given = _py_local_value(repo.trees[rel], scope, given)
        resolved = None if given is None else _py_config_value(repo, rel, given)
        transport = _py_shipped_str(resolved) or MCP_RUNS[func.attr]
        if transport not in MCP_HTTP_TRANSPORTS:
            return None
        host = _py_kwarg(call, "host")
        if host is None:
            host, host_rel, host_scope = (
                _py_kwarg(servers[key], "host"),
                key[0],
                server_scopes.get(key),
            )
    else:
        return None
    if any(
        k.arg in MCP_AUTH_ARGS
        and not (isinstance(k.value, ast.Constant) and k.value.value is None)
        and not (
            isinstance(k.value, ast.Name) and _py_none_by_default(repo.trees[key[0]], k.value.id)
        )
        for k in servers[key].keywords
    ):
        return None
    if host is None:
        return None  # the libraries' and uvicorn's default, 127.0.0.1
    host = _py_local_value(repo.trees[host_rel], host_scope, host)
    if host is None:
        return None
    host = _py_shipped_str(_py_config_value(repo, host_rel, host))
    if host is None:
        return None  # read from config with no literal default: not shown
    return None if host in LOOPBACK else (key, host)


def _py_shipped_str(expr) -> str | None:
    """A string setting's shipped value: a literal, the literal default of an
    environment read (`os.getenv("HOST", "0.0.0.0")` or `os.getenv("A") or
    os.getenv("B") or "0.0.0.0"`), either one through .lower() or .strip().
    None when it has none."""
    while (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr in ("lower", "strip")
        and not expr.args
    ):
        expr = expr.func.value
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or) and len(expr.values) >= 2:
        for val in expr.values[:-1]:
            if _py_shipped_str(val) not in (None, ""):
                return _py_shipped_str(val)
            unwrapped = val
            while (
                isinstance(unwrapped, ast.Call)
                and isinstance(unwrapped.func, ast.Attribute)
                and unwrapped.func.attr in ("lower", "strip")
                and not unwrapped.args
            ):
                unwrapped = unwrapped.func.value
            if not (
                isinstance(unwrapped, ast.Call) and _py_name(unwrapped.func) in ("getenv", "get")
            ):
                return None
        return _py_shipped_str(expr.values[-1])
    if isinstance(expr, ast.Call) and _py_name(expr.func) in ("getenv", "get"):
        expr = expr.args[1] if len(expr.args) > 1 else _py_kwarg(expr, "default")
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    return None


def _py_none_by_default(tree, name: str) -> bool:
    """Whether a module binds name to None at its top level and nowhere else at that
    level, so any other value is set only inside a branch: auth that ships off
    (`_auth = None` / `if cfg.oauth: _auth = OAuthProxy(...)`)."""
    top = _py_top_bindings(tree, name)
    if not top or not all(isinstance(v, ast.Constant) and v.value is None for v in top):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Global) and name in node.names:
            return False  # set by a function at run time: not shown
        if isinstance(node, ast.If) and all(
            any(_py_bound(n, name) is not None for s in branch for n in ast.walk(s))
            for branch in (node.body, node.orelse)
        ):
            return False  # if/else sets it on both paths
    return True


def _py_top_bindings(tree, name: str) -> list:
    """The values assigned to name by the statements directly in tree's body."""
    return [v for n in tree.body if (v := _py_bound(n, name)) is not None]


def _py_config_value(repo: _PyRepo, rel: str, expr):
    """What a config attribute `cfg.host` ships with, where cfg is bound at the top of
    this file to `Config(...)` or to a repo function that returns `Config(...)`: the
    keyword that call passes, else the class field's default. An attribute read on a
    config class itself (`Config.HOST`, Flask's config-class pattern) is that class's
    own binding (_py_class_named). Any other expression is returned as it is; None when
    the attribute cannot be followed."""
    if not (isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name)):
        return expr
    calls = [v for v in _py_top_bindings(repo.trees[rel], expr.value.id) if isinstance(v, ast.Call)]
    if not calls:
        cls = _py_class_named(repo, rel, expr.value.id)
        values = _py_top_bindings(cls, expr.attr) if cls is not None else []
        return values[0] if len(values) == 1 else None
    if len(calls) != 1:
        return None
    call = calls[0]
    loader = _py_handler_fn(repo, rel, call.func)
    if loader is not None and loader[1].name != "__call__":
        returned = _py_returns(loader[1])
        if len(returned) != 1 or not isinstance(returned[0], ast.Call):
            return None
        call = returned[0]
    given = _py_kwarg(call, expr.attr)
    if given is not None:
        return given
    if call.args:
        return None  # passed by position: which field gets which value is not followed
    classes = [c for _, c in repo.iter_classes(_py_name(call.func))]
    if len(classes) != 1:
        return None
    defaults = _py_top_bindings(classes[0], expr.attr)
    return defaults[0] if len(defaults) == 1 else None


def _py_class_named(repo: _PyRepo, rel: str, name: str):
    """The class a name refers to in this file: defined at its top, or imported by
    name from a repo module (anywhere in the file). None unless exactly one."""
    local = [n for n in repo.trees[rel].body if isinstance(n, ast.ClassDef) and n.name == name]
    if local:
        return local[0] if len(local) == 1 else None
    imported = _py_imported(repo, rel, name)
    if imported is None:
        return None
    module, original = imported
    found = [c for f, c in repo.iter_classes(original) if _py_in_module(repo, f, module)]
    return found[0] if len(found) == 1 else None


def _py_kwarg(call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _py_mcp_http_finding(repo, servers, key, rel, call, host: str) -> Finding:
    s_rel, var = key
    ctor = servers[key]
    return Finding(
        rule=MCP_HTTP_RULE,
        cwe="CWE-306",
        base_severity=Severity.medium,
        evidence_tier=EvidenceTier.pattern_only,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(
                file=s_rel,
                line=ctor.lineno,
                snippet=repo.lines[s_rel][ctor.lineno - 1].strip(),
                kind=StepKind.source,
                note="MCP server built with no auth argument",
            ),
            FlowStep(
                file=rel,
                line=call.lineno,
                snippet=repo.lines[rel][call.lineno - 1].strip(),
                kind=StepKind.sink,
                note=f"served over HTTP on {host}",
            ),
        ],
        message=(
            f"MCP server {var} is served over HTTP on {host} with no auth: anyone who can "
            "reach that address can list and call every tool. Pass auth= (or token_verifier=) "
            "to FastMCP, or bind to 127.0.0.1 if it is meant to be local."
        ),
    )


def _py_mcp_route_finding(repo, rel, deco, h_rel, fn) -> Finding | None:
    """A `custom_route(path, methods=[...])` write route registered at rel, not a public
    path, whose handler (in h_rel) shows no auth check."""
    path = _py_str(deco.args[0]) if deco.args else _py_kwarg_str(deco, "path")
    listed = _py_kwarg(deco, "methods") or (deco.args[1] if len(deco.args) > 1 else None)
    methods = [
        e.value.upper()
        for e in getattr(listed, "elts", [])
        if isinstance(e, ast.Constant) and isinstance(e.value, str)
    ]
    segments = [s for s in path.split("/") if s]
    if path.startswith("{}"):
        return None  # f-string prefix chosen at run time, often a secret path: not shown
    if not segments or not WRITE_METHODS & set(methods):
        return None
    if any(PUBLIC_SEGMENT.match(s) for s in segments) or _py_mentions_auth(fn):
        return None
    method = "/".join(methods)
    return Finding(
        rule=MCP_ROUTE_RULE,
        cwe="CWE-306",
        base_severity=Severity.medium,
        evidence_tier=EvidenceTier.pattern_only,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(
                file=h_rel,
                line=fn.lineno,
                snippet=repo.lines[h_rel][fn.lineno - 1].strip(),
                kind=StepKind.source,
                note="handler checks no auth",
            ),
            FlowStep(
                file=rel,
                line=deco.lineno,
                snippet=repo.lines[rel][deco.lineno - 1].strip(),
                kind=StepKind.sink,
                note=f"{method} {path} is a custom route: the server's auth does not cover it",
            ),
        ],
        entries=[Entry(kind="http", framework="fastmcp", methods=methods, path=path)],
        message=(
            f"{method} {path} is a FastMCP custom route, which the server's auth never "
            f"covers, and its handler checks no auth. Anyone who can reach the server can "
            f"call {fn.name}. Check auth in the handler, or serve the route from an app "
            "with its own auth."
        ),
    )


UNSET_RULE = "py-auth-skipped-when-secret-unset"
SECRET_NAME = re.compile(r"(?i)key|secret|token|password")
DENY_EXC = re.compile(r"(?i)http|unauthori|forbidden|permission|denied|auth")
ENV_GETS = frozenset(["getenv", "get"])
STATUS_CALL = re.compile(r"(?i)^abort$|exception$|error$|response$")


def _py_unset_secret_findings(repo: _PyRepo) -> list[Finding]:
    """Auth checks that are skipped while their secret is not set, where the secret
    ships empty: `if not key: return True` before the key is compared, or `if secret:
    <compare and reject>` with nothing that rejects otherwise (UNSET_RULE, CWE-306).
    The secret's default is read from an env lookup or from the config classes' fields
    of that name; a secret whose default is not found is not reported."""
    findings = []
    for rel in sorted(repo.secret_refuse_files):
        tree = repo.trees[rel]
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                continue

            def _walk_stmts(stmts: list[ast.stmt], _rel: str = rel, _fn: ast.AST = fn) -> None:
                for i, stmt in enumerate(stmts):
                    if isinstance(stmt, ast.If):
                        f = _py_unset_gate(repo, _rel, _fn, stmt, stmts[i + 1 :])
                        if f is not None:
                            findings.append(f)
                    elif isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                        continue
                    for attr in ("body", "orelse", "finalbody"):
                        sub = getattr(stmt, attr, None)
                        if isinstance(sub, list) and sub and isinstance(sub[0], ast.stmt):
                            _walk_stmts(sub, _rel, _fn)
                    for handler in getattr(stmt, "handlers", ()):
                        _walk_stmts(handler.body, _rel, _fn)
                    for case in getattr(stmt, "cases", ()):
                        _walk_stmts(case.body, _rel, _fn)

            _walk_stmts(fn.body)
    return findings


def _py_unset_gate(
    repo: _PyRepo, rel: str, fn, node: ast.If, after: list | None = None
) -> Finding | None:
    test, unset_first = node.test, False
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test, unset_first = test.operand, True
    elif (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value is None
    ):
        unset_first = isinstance(test.ops[0], ast.Is)
        test = test.left
    if not (isinstance(test, ast.Name | ast.Attribute) and SECRET_NAME.search(_py_tail(test))):
        return None
    if unset_first:
        # `if not key: return ...`: an early way out, then the check.
        unset = node.body
        if not isinstance(unset[-1], ast.Return) or _py_rejects(unset):
            return None
        checked = _py_after(fn, node) if after is None else after
    else:
        unset, checked = node.orelse, node.body
        if _py_rejects(unset):
            return None
    if not (_py_auth_refuses(checked) and _py_compares_secret(fn, checked, test)):
        return None
    if not _py_ships_empty(repo, rel, fn, test):
        return None
    name = ast.unparse(test)
    return Finding(
        rule=UNSET_RULE,
        cwe="CWE-306",
        base_severity=Severity.medium,
        evidence_tier=EvidenceTier.pattern_only,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(
                file=rel,
                line=fn.lineno,
                snippet=repo.lines[rel][fn.lineno - 1].strip(),
                kind=StepKind.source,
                note="auth check",
            ),
            FlowStep(
                file=rel,
                line=node.lineno,
                snippet=repo.lines[rel][node.lineno - 1].strip(),
                kind=StepKind.sink,
                note=f"skipped while {name} is not set, and it ships empty",
            ),
        ],
        message=(
            f"{fn.name} checks the caller's credential only when {name} is set, and {name} "
            "ships empty: unless the operator sets it, anyone who can reach the app passes. "
            "Fail closed: reject requests, or refuse to start, when no secret is configured."
        ),
    )


def _py_after(fn, node) -> list:
    """The statements that follow node in the block that holds it."""
    for block in (fn, *_py_own_nodes(fn)):
        for name in ("body", "orelse", "finalbody"):
            stmts = getattr(block, name, None)
            if isinstance(stmts, list) and any(s is node for s in stmts):
                return stmts[[id(s) for s in stmts].index(id(node)) + 1 :]
    return []


def _py_tail(expr) -> str:
    return expr.attr if isinstance(expr, ast.Attribute) else expr.id


def _py_rejects(stmts) -> bool:
    """Anything that refuses the request: a raise, or a call given an error status
    (abort(503), JSONResponse(..., status_code=403))."""
    for n in (x for s in stmts for x in ast.walk(s)):
        if isinstance(n, ast.Raise) or (isinstance(n, ast.Call) and _py_error_status(n, 400)):
            return True
    return False


def _py_auth_refuses(stmts) -> bool:
    """An auth refusal: a call given a 401 or 403 status, or a raise of an HTTP or
    auth exception (HTTPException, Unauthorized, PermissionDenied)."""
    for n in (x for s in stmts for x in ast.walk(s)):
        if isinstance(n, ast.Call) and _py_error_status(n, 401, 403):
            return True
        if isinstance(n, ast.Raise) and n.exc is not None:
            exc = n.exc.func if isinstance(n.exc, ast.Call) else n.exc
            if DENY_EXC.search(_py_name(exc)):
                return True
    return False


def _py_error_status(call: ast.Call, *codes: int) -> bool:
    """The call is given one of codes as its status, or with a single code, any status
    from it up: `status_code=` or `status=`, or the first argument of abort or an
    exception or response class (HTTPException(401), abort(503))."""
    given = [k.value for k in call.keywords if k.arg in ("status_code", "status")]
    if call.args and STATUS_CALL.search(_py_name(call.func)):
        given.append(call.args[0])
    for v in given:
        if (
            isinstance(v, ast.Constant)
            and isinstance(v.value, int)
            and not isinstance(v.value, bool)
        ):
            if v.value in codes or (len(codes) == 1 and codes[0] <= v.value < 600):
                return True
    return False


def _py_compares_secret(fn, stmts, secret) -> bool:
    """The statements compare something to the secret, or to a value built from it
    (`expected = f"Bearer {secret}"`), with ==, != or a compare_digest call."""
    target = ast.dump(secret)
    built = set()
    for n in _py_own_nodes(fn):
        if isinstance(n, ast.Assign) and any(ast.dump(x) == target for x in ast.walk(n.value)):
            built |= {t.id for t in n.targets if isinstance(t, ast.Name)}

    def mentions(expr) -> bool:
        return any(
            ast.dump(x) == target or (isinstance(x, ast.Name) and x.id in built)
            for x in ast.walk(expr)
        )

    for n in (x for s in stmts for x in ast.walk(s)):
        if isinstance(n, ast.Compare) and any(isinstance(o, ast.Eq | ast.NotEq) for o in n.ops):
            if any(mentions(e) for e in [n.left, *n.comparators]):
                return True
        if isinstance(n, ast.Call) and _py_name(n.func) == "compare_digest":
            if any(mentions(a) for a in n.args):
                return True
    return False


def _py_ships_empty(repo: _PyRepo, rel: str, fn, secret) -> bool:
    """The secret's default is "" or None: an env lookup with no default or an empty
    one, or config class fields of that name that all default to "" or None."""
    value = secret
    if isinstance(secret, ast.Name):
        bound = _py_bindings(fn, secret.id) or _py_top_bindings(repo.trees[rel], secret.id)
        if len(bound) != 1:
            return False
        value = bound[0]
    if isinstance(value, ast.Call) and _py_name(value.func) in ENV_GETS:
        if "environ" not in ast.unparse(value.func) and _py_name(value.func) != "getenv":
            return False
        default = value.args[1] if len(value.args) > 1 else None
        return default is None or (
            isinstance(default, ast.Constant) and default.value in ("", None)
        )
    if not isinstance(value, ast.Attribute):
        return False
    if value.attr in repo.field_required:
        return False
    return repo.field_all_empty.get(value.attr, False)


def _py_required_field(cls: ast.ClassDef, name: str) -> bool:
    """The class declares the field with no default (`api_key: str`)."""
    return any(
        isinstance(n, ast.AnnAssign)
        and n.value is None
        and isinstance(n.target, ast.Name)
        and n.target.id == name
        for n in cls.body
    )


def _py_field_default(value):
    """A pydantic or dataclass field's default: `Field(default=x)`, `Field(x)` or
    `field(default=x)` give x; any other value is its own default."""
    if isinstance(value, ast.Call) and _py_name(value.func) in ("Field", "field"):
        return _py_kwarg(value, "default") or (value.args[0] if value.args else None)
    return value


IDOR_RULE = "py-object-without-owner-check"
COLLECTION_RULE = "py-collection-without-owner-filter"
_SQL_AGGREGATE = re.compile(
    r"(?i)^\s*SELECT\s+(?:DISTINCT\s+)?(?:COUNT|SUM|AVG|MIN|MAX)\s*\(|^\s*SELECT\s+EXISTS\s*\("
)
COLLECTION_TERMINALS = frozenset(
    ["all", "fetchall", "fetchmany", "scalars", "values", "values_list"]
)
DJANGO_COLLECTION_METHODS = frozenset(
    ["all", "filter", "exclude", "order_by", "values", "values_list"]
)
SINGLE_OR_MUTATION_CALLS = frozenset(
    [
        "get", "get_or_404", "first", "first_or_404", "one", "one_or_none",
        "scalar", "scalar_one", "scalar_one_or_none", "get_one", "get_object_or_404",
        "fetchone", "count", "exists", "delete", "update", "bulk_update", "bulk_delete",
        "insert", "create", "add", "add_all", "merge",
    ]
)  # fmt: skip
QUERY_CHAIN_METHODS = frozenset(
    [
        "filter", "filter_by", "where", "exclude", "order_by", "limit", "offset",
        "options", "join", "outerjoin", "distinct",
    ]
)  # fmt: skip
# A request value picks a record when it is a path variable or a parameter named for an id.
ID_NAME = re.compile(r"^(id|pk|uuid|key|slug)$|_(id|uuid|key|pk)$")
BODY_ID_KEY = re.compile(
    r"(?i)^(id|pk|uuid|key|slug|owner|user|account|tenant|org|workspace|team|project|member)$"
    r"|_(id|uuid|key|pk)$"
)
MEMBERSHIP_MODEL = re.compile(
    r"(?i)(member(ship)?|roster|collab(orator)?|participant|acl|user_?group|group_?user"
    r"|team_?user|org_?user|workspace_?user|project_?user|squad_?user)"
)
PAYLOAD_COLUMN = frozenset(
    ["body", "content", "text", "message", "title", "url", "amount", "price", "total"]
)
USER_TABLE = re.compile(r"(?i)^(users?|accounts?|members?|principals?|identit(y|ies))$")
BODY_CONTAINERS = frozenset(
    ["args", "form", "json", "get_json", "values", "GET", "POST", "query_params", "data"]
)
# The calls of an ORM read that take the record's key (stores.yaml's orm shapes, plus
# Flask-SQLAlchemy's *_or_404, Django's get_object_or_404, and list reads ending in .all()).
LOOKUPS = frozenset(
    [
        "get", "get_or_404", "first_or_404", "one", "one_or_none", "first", "all", "scalar",
        "scalar_one", "scalar_one_or_none", "scalars", "filter", "filter_by", "where",
        "get_one", "execute", "exec", "get_object_or_404", "fetchone", "fetchall", "fetchmany",
    ]
)  # fmt: skip
_NON_PRINCIPAL_CALLS = (
    LOOKUPS
    | COLLECTION_TERMINALS
    | frozenset(["get", "args", "form", "json", "get_json", "execute", "exec"])
)
# A raw SQL read fixed to public rows (`AND state = 'released'`, `AND is_public = 1`):
# like a model without an owner, a published record is not another user's.
PUBLIC_ROWS = re.compile(
    r"(?i)\b(is_)?(public|published|released|shared|visible)\s*=\s*((1|true)\b|'(1|true|yes)')"
    r"|\b(state|status|visibility)\s*=\s*'(public|published|released|shared|live|approved)'"
)
# A raw SQL table's declaration, for its column list (stores._sql_write reads INSERTs).
CREATE_TABLE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w.\"`\[\]]+)\s*\(", re.I)
# Flask's principals: the logged-in user, as flask_login and the usual patterns name it;
# "g.*" is any attribute of flask.g named for a user (g.user, g.user_id, g.current_user).
FLASK_PRINCIPALS = frozenset(["current_user", "request.user", "g.*"])
G_USER = re.compile(r"(?i)user|account|principal|identity|member")
# A model field naming who a record belongs to: owner_id, user_id, created_by, author...
# A reference, so `username` and `member_count` are not one.
OWNER_FIELD = re.compile(
    r"(?i)^(\w+_)?(owner|user|account|author|creator|created_by|tenant|org|organization"
    r"|workspace|team|member)(_id|_uuid|_pk)?$"
)


@dataclass
class _Lookup:
    """An ORM read keyed by a request value that the caller does not scope."""

    file: str
    line: int
    snippet: str
    origin_line: int | None = None


def _py_route_auth_state(
    repo: _PyRepo, rel, fn, deco, ctx_deps, *, django_user_only: bool = False
) -> tuple[bool, set[str], list]:
    """Return `(is_login_only, principals, non_dep_params)` for a route handler."""
    deps = ctx_deps + [(rel, d) for d in _py_dep_list(deco)] + _py_param_deps(repo, rel, fn)
    deps += [
        (rel, d) for d in fn.decorator_list if d is not deco and _py_route(repo, rel, d) is None
    ]
    gated, login = _py_follow(repo, deps, 0, set())
    if gated or login is None or _py_calls_gate(repo, rel, fn, 0, set(), roles_only=True):
        return False, set(), []
    principals = set(FLASK_PRINCIPALS)
    params = _py_params(fn)
    if _py_name(deco.func) in DJANGO_ROUTES and params:
        # For IDOR, the full request carries the caller; for collection reads, only
        # request.user is the caller so request.GET/POST never act as principals.
        req_arg = params[0][0].arg
        principals.add(f"{req_arg}.user" if django_user_only else req_arg)
    non_dep_params = []
    for arg, default in params:
        dep = _py_depends(default) if default is not None else None
        ann_deps = _py_annotation_deps(repo, rel, arg.annotation)
        if dep is not None or ann_deps:
            if _py_follow(repo, [(rel, dep)] if dep is not None else ann_deps, 0, set())[1]:
                principals.add(arg.arg)
        else:
            non_dep_params.append((arg, default))
    return True, principals, non_dep_params


_SCALAR_ANNOTATIONS = frozenset(
    ["str", "int", "float", "bool", "bytes", "UUID", "Decimal", "date", "datetime", "Any", "None"]
)


def _is_scalar_annotation(ann) -> bool:
    if ann is None:
        return False
    if isinstance(ann, ast.Subscript):
        head = _py_name(ann.value)
        if head == "Literal":
            return True
        if head == "Annotated":
            first = ann.slice.elts[0] if isinstance(ann.slice, ast.Tuple) else ann.slice
            return _is_scalar_annotation(first)
        if head in ("Optional", "Union"):
            elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
            return bool(elts) and all(_is_scalar_annotation(e) for e in elts)
        return False
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        return _is_scalar_annotation(ann.left) and _is_scalar_annotation(ann.right)
    if isinstance(ann, ast.Constant) and ann.value is None:
        return True
    return _py_name(ann) in _SCALAR_ANNOTATIONS


def _py_idor(repo: _PyRepo, rel, fn, deco, method, path, ctx_deps) -> list[Finding]:
    """The record lookups of one route that a request value keys and that the caller's
    identity never scopes (docs/v2/idor.md)."""
    login_only, principals, non_dep_params = _py_route_auth_state(repo, rel, fn, deco, ctx_deps)
    if not login_only:
        return []
    # FastAPI writes `{name:converter}`, Flask `<converter:name>`.
    variables = {v.split(":")[0] for v in re.findall(r"\{([^}]+)\}", path)}
    variables |= {v.split(":")[-1] for v in re.findall(r"<([^>]+)>", path)}
    ids = set()
    model_params: set[str] = set()
    for arg, _ in non_dep_params:
        if arg.arg in variables or ID_NAME.search(arg.arg):
            ids.add(arg.arg)
        elif (
            arg.arg not in ("self", "cls", "db", "session", "conn", "request")
            and arg.arg not in principals
            and _py_name(arg.annotation) not in NOT_INPUT
            and not _is_scalar_annotation(arg.annotation)
        ):
            model_params.add(arg.arg)
    body_ids, body_id_vars, body_vars, has_inline_id = _py_body_ids(fn, model_params, principals)
    ids |= body_ids
    if not ids and not has_inline_id:
        if not model_params or not any(
            isinstance(n, ast.Call) and _uses(n, model_params) for n in ast.walk(fn)
        ):
            return []
    open_, _, _ = _py_lookups(
        repo,
        rel,
        fn,
        ids,
        principals,
        0,
        body_id_vars=body_id_vars,
        body_vars=body_vars,
        model_params=frozenset(model_params),
    )
    who = ", ".join(sorted(ids)) if ids else "a request id"
    source = FlowStep(
        file=rel,
        line=fn.lineno,
        snippet=repo.lines[rel][fn.lineno - 1].strip(),
        kind=StepKind.source,
        note=f"{who} from the request picks the record",
    )
    message = (
        f"{method} {path}: any logged-in user can reach another user's record. "
        f"{fn.name} looks it up by {who} from the request and never filters it by, or "
        "compares it with, the caller."
    )
    return [_idor_finding(source, look, message) for look in open_]


def _owner_finding(
    rule: str,
    cwe: str,
    source: FlowStep,
    look: _Lookup,
    message: str,
    sink_note: str,
    assumption_detail: str,
) -> Finding:
    sink = FlowStep(
        file=look.file,
        line=look.line,
        snippet=look.snippet,
        kind=StepKind.sink,
        note=sink_note,
    )
    return Finding(
        rule=rule,
        cwe=cwe,
        base_severity=Severity.high,
        evidence_tier=EvidenceTier.pattern_only,
        source_kind=SourceKind.http_input,
        flow=[source, sink],
        assumptions=[
            Assumption(
                kind="owner-check-not-found",
                file=look.file,
                line=look.line,
                detail=assumption_detail,
            )
        ],
        message=message,
    )


def _idor_finding(source: FlowStep, look: _Lookup, message: str) -> Finding:
    return _owner_finding(
        IDOR_RULE,
        "CWE-639",
        source,
        look,
        message,
        "record looked up by that value, with no owner filter or check",
        "no value of the logged-in user filters this lookup or is "
        "compared with the record it returns; a check made elsewhere "
        "(row policy, middleware, a call not followed) is not seen",
    )


def _collection_finding(source: FlowStep, look: _Lookup, message: str) -> Finding:
    return _owner_finding(
        COLLECTION_RULE,
        "CWE-862",
        source,
        look,
        message,
        "collection read with no owner filter derived from the caller",
        "no value of the logged-in user filters this collection read; "
        "a check made elsewhere (row policy, middleware, a call not followed) is not seen",
    )


def _py_collection_reads(
    repo: _PyRepo,
    rel,
    fn,
    deco,
    method,
    path,
    ctx_deps,
    idor_seen: set[tuple[str, int]] = frozenset(),
) -> list[Finding]:
    """Collection/list reads of owned models returned by a login-only route with no
    caller-derived filter."""
    login_only, principals, _ = _py_route_auth_state(
        repo, rel, fn, deco, ctx_deps, django_user_only=True
    )
    if not login_only:
        return []
    open_ = [
        look
        for look in _py_collection_lookups(repo, rel, fn, principals, 0)
        if (look.file, look.line) not in idor_seen
        and (look.origin_line is None or (look.file, look.origin_line) not in idor_seen)
    ]
    if not open_:
        return []
    source = FlowStep(
        file=rel,
        line=fn.lineno,
        snippet=repo.lines[rel][fn.lineno - 1].strip(),
        kind=StepKind.source,
        note="login-only route returns rows of an owned model",
    )
    message = (
        f"{method} {path}: any logged-in user can list another user's records. "
        f"{fn.name} returns rows of an owned model without filtering by the caller."
    )
    return [_collection_finding(source, look, message) for look in open_]


def _raw_sql_select_unscoped(repo: _PyRepo, sql_text: str) -> bool:
    if not sql_text or PUBLIC_ROWS.search(sql_text) or _SQL_AGGREGATE.search(sql_text):
        return False
    selected = stores._sql_select(sql_text)
    return selected is not None and selected[0] in repo.tables


def _resolve_sql_arg(expr, sql_vars: dict[str, str]) -> str:
    if isinstance(expr, ast.Name):
        return sql_vars.get(expr.id, "")
    return _py_str(expr)


def _chain_root_info(expr) -> tuple[ast.AST, list[str]]:
    """Return `(root_node, attr_names_from_root_to_outer)` for a call/attribute chain."""
    attrs: list[str] = []
    cur = expr
    while True:
        if isinstance(cur, ast.Call):
            if isinstance(cur.func, ast.Attribute):
                attrs.append(cur.func.attr)
                cur = cur.func.value
                continue
            break
        if isinstance(cur, ast.Attribute):
            attrs.append(cur.attr)
            cur = cur.value
            continue
        break
    attrs.reverse()
    return cur, attrs


def _has_owned_model(repo: _PyRepo, node, models: frozenset) -> bool:
    return any(isinstance(n, ast.Name) and n.id in repo.models | models for n in ast.walk(node))


def _is_django_objects_chain(expr, repo: _PyRepo, models: frozenset) -> bool:
    root, attrs = _chain_root_info(expr)
    return (
        isinstance(root, ast.Name)
        and root.id in repo.models | models
        and bool(attrs)
        and attrs[0] == "objects"
    )


def _is_orm_query_start(expr, repo: _PyRepo, models: frozenset) -> tuple[bool, bool]:
    """Return `(is_query_start, is_django_qs)` for `db.query(M)...`, `self.db.query(M)...`,
    `M.query...`, `M.objects...`, `select(M)...`, or `sa.select(M)...`."""
    if not isinstance(expr, ast.Call | ast.Attribute):
        return False, False
    outer_name = _py_name(expr.func) if isinstance(expr, ast.Call) else expr.attr
    if outer_name in SINGLE_OR_MUTATION_CALLS:
        return False, False
    root, attrs = _chain_root_info(expr)
    if isinstance(root, ast.Name) and root.id in repo.models | models:
        if attrs and attrs[0] == "objects":
            return True, True
        if outer_name in COLLECTION_TERMINALS:
            return False, False
        if attrs and attrs[0] == "query":
            return True, False
    if outer_name in COLLECTION_TERMINALS:
        return False, False
    if isinstance(root, ast.Call) and _py_name(root.func) == "select":
        if _has_owned_model(repo, root, models):
            return True, False
    if isinstance(root, ast.Name) and "select" in attrs:
        # Module-qualified `sa.select(Experiment).where(...)`.
        cur = expr
        while isinstance(cur, ast.Call):
            if _py_name(cur.func) == "select" and _has_owned_model(repo, cur, models):
                return True, False
            cur = cur.func.value if isinstance(cur.func, ast.Attribute) else None
    if "query" in attrs and _has_owned_model(repo, expr, models):
        cur = expr
        while isinstance(cur, ast.Call | ast.Attribute):
            if isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute):
                if cur.func.attr == "query" and _has_owned_model(repo, cur, models):
                    return True, False
                cur = cur.func.value
            elif isinstance(cur, ast.Attribute):
                if cur.attr == "query":
                    return True, False
                cur = cur.value
            else:
                break
    return False, False


def _is_query_refinement(
    expr, query_vars: dict[str, tuple[int, bool, bool]]
) -> tuple[str, bool] | None:
    """If `expr` refines a tracked query variable (`q.filter(...)`), return `(var, is_django_qs)`."""
    if not isinstance(expr, ast.Call):
        return None
    root, attrs = _chain_root_info(expr)
    if not (isinstance(root, ast.Name) and root.id in query_vars and attrs):
        return None
    is_dj = query_vars[root.id][2]
    if is_dj:
        allowed = QUERY_CHAIN_METHODS | DJANGO_COLLECTION_METHODS
        return (root.id, True) if all(a in allowed for a in attrs) else None
    if all(a in QUERY_CHAIN_METHODS for a in attrs):
        return root.id, False
    return None


def _is_ownership_filter_test(expr, principals: set[str]) -> bool:
    """Whether `expr` enforces a caller-derived ownership condition on every path:
    no top-level `or` arm that lacks a principal (e.g. `r.is_active or r.owner_id == user.id`)."""
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        return all(_is_ownership_filter_test(v, principals) for v in expr.values)
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        return any(_is_ownership_filter_test(v, principals) for v in expr.values)
    if isinstance(expr, ast.Compare):
        return _uses(expr, principals)
    if isinstance(expr, ast.Call):
        return _uses(expr, principals)
    return False


def _is_ownership_guard_expr(expr, var: str, principals: set[str]) -> bool:
    """Whether `expr` actually compares or checks `var` against caller identity,
    rejecting bare truthiness (`if user and rows:`) or `if not rows or not user.is_active:`."""
    others = principals - {var}
    if isinstance(expr, ast.Compare):
        return _uses(expr, {var}) and _uses(expr, others)
    if isinstance(expr, ast.Call):
        cname = _py_name(expr.func)
        if PREDICATE & set(_words(cname)) or PRIV_CALL.search(cname):
            return _uses(expr, {var}) and _uses(expr, others)
        return False
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        return any(_is_ownership_guard_expr(v, var, principals) for v in expr.values)
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return _is_ownership_guard_expr(expr.operand, var, principals)
    return False


def _is_simple_principal_expr(value, principals: set[str]) -> bool:
    """Whether `value` derives a single caller-identity value (not a dict/list/comprehension/ifexp)."""
    if isinstance(value, ast.Name):
        return value.id in principals
    if isinstance(value, ast.Attribute):
        return _is_principal_node(value, principals) or _is_simple_principal_expr(
            value.value, principals
        )
    if isinstance(value, ast.Subscript):
        return _is_simple_principal_expr(value.value, principals)
    if isinstance(value, ast.Call):
        cname = _py_name(value.func)
        if cname in _NON_PRINCIPAL_CALLS:
            return False
        if isinstance(value.func, ast.Attribute) and isinstance(value.func.value, ast.Name):
            if value.func.value.id == "request" and cname != "user":
                return False
        all_inputs = list(value.args) + [k.value for k in value.keywords]
        if isinstance(value.func, ast.Attribute) and _is_simple_principal_expr(
            value.func.value, principals
        ):
            return not all_inputs or all(
                _is_simple_principal_expr(a, principals) or isinstance(a, ast.Constant)
                for a in all_inputs
            )
        return bool(all_inputs) and any(
            _is_simple_principal_expr(a, principals) for a in all_inputs
        )
    return False


def _filters_by_principal(expr, principals: set[str]) -> bool:
    """Whether `expr` filters rows by a caller principal (comprehension `if` or `filter(...)`)."""
    if isinstance(expr, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
        for gen in expr.generators:
            if any(_is_ownership_filter_test(if_clause, principals) for if_clause in gen.ifs):
                return True
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "filter"
        and expr.args
        and _uses(expr.args[0], principals)
    ):
        return True
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id in ("list", "tuple", "set")
        and expr.args
    ):
        return _filters_by_principal(expr.args[0], principals)
    return False


def _target_names(target) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Tuple | ast.List):
        out: list[str] = []
        for elt in target.elts:
            out.extend(_target_names(elt))
        return out
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return []


def _dedup_lookups(lookups: list[_Lookup]) -> list[_Lookup]:
    seen: set[tuple[str, int]] = set()
    out: list[_Lookup] = []
    for look in lookups:
        key = (look.file, look.line)
        if key not in seen:
            seen.add(key)
            out.append(look)
    return out


def _always_in_branch(node, expr, parents: dict, related: set) -> bool:
    """Like `_always`, but rejects any enclosing `if`, `except`, `match` case, or loop
    so conditional refinements (`if user.prefers_mine_only: stmt = stmt.where(...)`)
    never count as unconditional."""
    for b in ast.walk(expr):
        if isinstance(b, ast.BoolOp) and isinstance(b.op, ast.And):
            if not all(_uses(v, related) for v in b.values):
                return False
    child, up = node, parents.get(id(node))
    while up is not None:
        if isinstance(up, ast.For | ast.AsyncFor) and child is not up.iter:
            return False
        if isinstance(up, ast.While) and child is not up.test:
            return False
        if isinstance(up, ast.If) and child is not up.test:
            return False
        if isinstance(up, ast.ExceptHandler | ast.match_case):
            return False
        child, up = up, parents.get(id(up))
    return True


@dataclass
class _CollState:
    sql_vars: dict[str, str]
    # var -> (origin_line, is_scoped, is_django_qs)
    query_vars: dict[str, tuple[int, bool, bool]]
    # var -> (exec_line, is_scoped)
    cursor_vars: dict[str, tuple[int, bool]]
    row_vars: dict[str, list[_Lookup]]
    principals: set[str]

    def copy(self) -> _CollState:
        return _CollState(
            sql_vars=dict(self.sql_vars),
            query_vars=dict(self.query_vars),
            cursor_vars={k: v for k, v in self.cursor_vars.items()},
            row_vars={k: list(v) for k, v in self.row_vars.items()},
            principals=set(self.principals),
        )

    def invalidate(self, name: str) -> None:
        self.sql_vars.pop(name, None)
        self.query_vars.pop(name, None)
        self.cursor_vars.pop(name, None)
        self.row_vars.pop(name, None)
        self.principals.discard(name)


def _merge_coll_states(states: list[_CollState]) -> _CollState:
    if not states:
        return _CollState({}, {}, {}, {}, set())
    if len(states) == 1:
        return states[0].copy()
    principals = set.intersection(*(s.principals for s in states))
    sql_vars = {
        k: v for k, v in states[0].sql_vars.items() if all(s.sql_vars.get(k) == v for s in states)
    }
    query_vars: dict[str, tuple[int, bool, bool]] = {}
    for k in {k for s in states for k in s.query_vars}:
        entries = [s.query_vars[k] for s in states if k in s.query_vars]
        orig_line = entries[0][0]
        is_scoped = len(entries) == len(states) and all(e[1] for e in entries)
        is_dj = any(e[2] for e in entries)
        query_vars[k] = (orig_line, is_scoped, is_dj)
    cursor_vars: dict[str, tuple[int, bool]] = {}
    for k in {k for s in states for k in s.cursor_vars}:
        entries = [s.cursor_vars[k] for s in states if k in s.cursor_vars]
        exec_line = entries[0][0]
        is_scoped = len(entries) == len(states) and all(e[1] for e in entries)
        cursor_vars[k] = (exec_line, is_scoped)
    row_vars: dict[str, list[_Lookup]] = {}
    for k in {k for s in states for k in s.row_vars}:
        merged = _dedup_lookups([lk for s in states for lk in s.row_vars.get(k, ())])
        if merged:
            row_vars[k] = merged
    return _CollState(sql_vars, query_vars, cursor_vars, row_vars, principals)


def _py_collection_lookups(
    repo: _PyRepo,
    rel: str,
    fn,
    principals: set[str],
    depth: int,
    models: frozenset = frozenset(),
) -> list[_Lookup]:
    """Unscoped collection/list reads returned by `fn` (or helpers it calls)."""
    parents = {id(c): p for p in ast.walk(fn) for c in ast.iter_child_nodes(p)}

    def lookup(lineno: int, origin_line: int | None = None) -> _Lookup:
        return _Lookup(rel, lineno, repo.lines[rel][lineno - 1].strip(), origin_line=origin_line)

    def query_var_lookup(var: str, lineno: int, state: _CollState) -> list[_Lookup]:
        orig_line, is_scoped, _ = state.query_vars[var]
        return [] if is_scoped else [lookup(lineno, origin_line=orig_line)]

    def collection_lookups_for(expr, state: _CollState) -> list[_Lookup]:
        if not isinstance(expr, ast.Call):
            return []
        outer = _py_name(expr.func)
        # 1. Helper call returning an unscoped collection.
        if (
            depth < MAX_HELPER_DEPTH
            and outer not in COLLECTION_TERMINALS | SINGLE_OR_MUTATION_CALLS | {"execute", "exec"}
        ):
            locators = _py_method_candidate_locators(
                repo, rel, expr, fn, list(repo.funcs.get(outer, ()))
            )
            found = [
                (f_rel, f)
                for f_rel, f_lineno, def_name in locators
                if (f := repo.trees.node(f_rel, f_lineno, def_name, False)) is not None
            ]
            if found:
                got: list[_Lookup] = []
                for f_rel, f in found:
                    params = [a.arg for a, _ in _py_params(f)]
                    if params[:1] in (["self"], ["cls"]) and isinstance(expr.func, ast.Attribute):
                        params = params[1:]
                    bound = {params[i]: a for i, a in enumerate(expr.args) if i < len(params)}
                    bound |= {k.arg: k.value for k in expr.keywords if k.arg in params}
                    f_principals = {
                        p for p, a in bound.items() if _uses(a, state.principals)
                    } | FLASK_PRINCIPALS
                    f_models = frozenset(
                        p
                        for p, a in bound.items()
                        if isinstance(a, ast.Name) and a.id in repo.models | models
                    )
                    inner = _py_collection_lookups(
                        repo, f_rel, f, f_principals, depth + 1, f_models
                    )
                    if f_models and inner:
                        got.append(lookup(expr.lineno))
                    else:
                        got.extend(inner)
                if got:
                    return _dedup_lookups(got)

        if _uses(expr, state.principals):
            return []

        # 2. Inline raw SQL / ORM execute / cursor fetch.
        if outer in ("fetchall", "fetchmany") and isinstance(expr.func, ast.Attribute):
            recv = expr.func.value
            if isinstance(recv, ast.Name) and recv.id in state.cursor_vars:
                return [] if state.cursor_vars[recv.id][1] else [lookup(expr.lineno)]
            if (
                isinstance(recv, ast.Call)
                and _py_name(recv.func) in ("execute", "exec")
                and recv.args
            ):
                arg0 = recv.args[0]
                if isinstance(arg0, ast.Name) and arg0.id in state.query_vars:
                    return query_var_lookup(arg0.id, expr.lineno, state)
                if isinstance(arg0, ast.Call) and _is_orm_query_start(arg0, repo, models)[0]:
                    return [lookup(expr.lineno)]
                if _raw_sql_select_unscoped(repo, _resolve_sql_arg(arg0, state.sql_vars)):
                    return [lookup(expr.lineno)]
                return []
        if outer == "list" and len(expr.args) == 1:
            arg0 = expr.args[0]
            if isinstance(arg0, ast.Name):
                if arg0.id in state.cursor_vars and not state.cursor_vars[arg0.id][1]:
                    return [lookup(expr.lineno)]
                if arg0.id in state.query_vars and not state.query_vars[arg0.id][1]:
                    return query_var_lookup(arg0.id, expr.lineno, state)
                return []
            if isinstance(arg0, ast.Call):
                if _is_orm_query_start(arg0, repo, models)[0]:
                    return [lookup(expr.lineno)]
                inner = collection_lookups_for(arg0, state)
                if inner:
                    return inner
        if outer == "execute" and expr.args:
            arg0 = expr.args[0]
            if isinstance(arg0, ast.Name) and arg0.id in state.query_vars:
                return query_var_lookup(arg0.id, expr.lineno, state)
            if isinstance(arg0, ast.Call) and _is_orm_query_start(arg0, repo, models)[0]:
                return [lookup(expr.lineno)]
            if _raw_sql_select_unscoped(repo, _resolve_sql_arg(arg0, state.sql_vars)):
                return [lookup(expr.lineno)]

        # 3. Execution of a tracked query builder variable or chained `.scalars()`.
        if outer == "scalars" and isinstance(expr.func, ast.Attribute) and not expr.args:
            recv = expr.func.value
            if (
                isinstance(recv, ast.Call)
                and _py_name(recv.func) in ("execute", "exec")
                and recv.args
            ):
                arg0 = recv.args[0]
                if isinstance(arg0, ast.Name) and arg0.id in state.query_vars:
                    return query_var_lookup(arg0.id, expr.lineno, state)
                if isinstance(arg0, ast.Call) and _is_orm_query_start(arg0, repo, models)[0]:
                    return [lookup(expr.lineno)]
        if outer == "all" and isinstance(expr.func, ast.Attribute):
            recv = expr.func.value
            if isinstance(recv, ast.Name) and recv.id in state.query_vars:
                return query_var_lookup(recv.id, expr.lineno, state)
            if (
                isinstance(recv, ast.Call)
                and _py_name(recv.func) in ("scalars", "exec", "execute")
                and recv.args
                and isinstance(recv.args[0], ast.Name)
                and recv.args[0].id in state.query_vars
            ):
                return query_var_lookup(recv.args[0].id, expr.lineno, state)
            if (
                isinstance(recv, ast.Call)
                and _py_name(recv.func) == "scalars"
                and isinstance(recv.func, ast.Attribute)
                and isinstance(recv.func.value, ast.Call)
                and _py_name(recv.func.value.func) in ("execute", "exec")
                and recv.func.value.args
                and isinstance(recv.func.value.args[0], ast.Name)
                and recv.func.value.args[0].id in state.query_vars
            ):
                return query_var_lookup(recv.func.value.args[0].id, expr.lineno, state)
        if outer == "scalars" and expr.args:
            arg0 = expr.args[0]
            if isinstance(arg0, ast.Name) and arg0.id in state.query_vars:
                return query_var_lookup(arg0.id, expr.lineno, state)
            if isinstance(arg0, ast.Call) and _is_orm_query_start(arg0, repo, models)[0]:
                return [lookup(expr.lineno)]

        # 4. Inline ORM collection call.
        if outer in COLLECTION_TERMINALS and _has_owned_model(repo, expr, models):
            root, attrs = _chain_root_info(expr)
            if any(a in SINGLE_OR_MUTATION_CALLS for a in attrs):
                return []
            if (
                isinstance(root, ast.Name)
                and root.id in repo.models | models
                and attrs
                and attrs[0] in ("query", "objects")
            ) or _has_orm_query_in_chain(expr, repo, models):
                return [lookup(expr.lineno)]
        if outer in DJANGO_COLLECTION_METHODS and _is_django_objects_chain(expr, repo, models):
            _, attrs = _chain_root_info(expr)
            if not any(a in SINGLE_OR_MUTATION_CALLS for a in attrs):
                return [lookup(expr.lineno)]
        return []

    def _has_orm_query_in_chain(expr, repo_: _PyRepo, models_: frozenset) -> bool:
        for n in ast.walk(expr):
            if isinstance(n, ast.Call) and _has_owned_model(repo_, n, models_):
                if _py_name(n.func) == "select":
                    return True
                if isinstance(n.func, ast.Attribute) and n.func.attr == "query":
                    return True
        return False

    def collect_return_lookups(expr, state: _CollState) -> list[_Lookup]:
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "len":
            return []
        if _filters_by_principal(expr, state.principals):
            return []
        if isinstance(expr, ast.Call):
            direct = collection_lookups_for(expr, state)
            if direct:
                return direct
            out: list[_Lookup] = []
            for arg in expr.args:
                out.extend(collect_return_lookups(arg, state))
            for kw in expr.keywords:
                out.extend(collect_return_lookups(kw.value, state))
            return out
        if isinstance(expr, ast.Name):
            if expr.id in state.row_vars:
                return list(state.row_vars[expr.id])
            if expr.id in state.query_vars:
                orig_line, is_scoped, is_dj = state.query_vars[expr.id]
                if is_dj and not is_scoped:
                    return [lookup(orig_line, origin_line=orig_line)]
            return []
        if isinstance(expr, ast.Dict):
            out = []
            for v in expr.values:
                if v is not None:
                    out.extend(collect_return_lookups(v, state))
            return out
        if isinstance(expr, ast.List | ast.Tuple | ast.Set):
            out = []
            for elt in expr.elts:
                out.extend(collect_return_lookups(elt, state))
            return out
        out = []
        for child in ast.iter_child_nodes(expr):
            out.extend(collect_return_lookups(child, state))
        return out

    def handle_execute(
        stmt: ast.stmt, call: ast.Call, assign_target: str | None, state: _CollState
    ) -> None:
        if not (isinstance(call.func, ast.Attribute) and call.func.attr == "execute" and call.args):
            return
        cur_name = call.func.value.id if isinstance(call.func.value, ast.Name) else None
        sql_text = _resolve_sql_arg(call.args[0], state.sql_vars)
        if _raw_sql_select_unscoped(repo, sql_text):
            related = state.principals | ({cur_name} if cur_name else set())
            scoped = _uses(call, state.principals) and _always_in_branch(
                stmt, call, parents, related
            )
            if cur_name:
                state.cursor_vars[cur_name] = (call.lineno, scoped)
            if assign_target:
                state.cursor_vars[assign_target] = (call.lineno, scoped)
        else:
            if cur_name:
                state.cursor_vars.pop(cur_name, None)
            if assign_target:
                state.cursor_vars.pop(assign_target, None)

    def assign_var(stmt: ast.stmt, name: str, value: ast.AST, state: _CollState) -> None:
        if _is_simple_principal_expr(value, state.principals):
            state.principals.add(name)
        else:
            state.principals.discard(name)

        sql_lit = _py_str(value)
        if sql_lit:
            state.sql_vars[name] = sql_lit
        else:
            state.sql_vars.pop(name, None)

        if (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and value.func.attr == "execute"
        ):
            handle_execute(stmt, value, name, state)
        elif (
            isinstance(value, ast.Call)
            and _py_name(value.func) == "scalars"
            and isinstance(value.func, ast.Attribute)
            and isinstance(value.func.value, ast.Call)
            and _py_name(value.func.value.func) in ("execute", "exec")
            and value.func.value.args
        ):
            state.cursor_vars.pop(name, None)
            arg0 = value.func.value.args[0]
            if isinstance(arg0, ast.Name) and arg0.id in state.query_vars:
                state.query_vars[name] = state.query_vars[arg0.id]
                state.row_vars.pop(name, None)
                return
            is_qs, is_dj = _is_orm_query_start(arg0, repo, models)
            if is_qs:
                scoped = _uses(arg0, state.principals) and _always_in_branch(
                    stmt, arg0, parents, state.principals | {name}
                )
                state.query_vars[name] = (stmt.lineno, scoped, is_dj)
                state.row_vars.pop(name, None)
                return
        else:
            state.cursor_vars.pop(name, None)

        refined = _is_query_refinement(value, state.query_vars)
        if refined is not None:
            q_var, is_dj = refined
            orig_line, prev_scoped, _ = state.query_vars[q_var]
            now_scoped = prev_scoped or (
                _uses(value, state.principals)
                and _always_in_branch(stmt, value, parents, state.principals | {name, q_var})
            )
            state.query_vars[name] = (orig_line, now_scoped, is_dj)
            state.row_vars.pop(name, None)
            return
        is_qstart, is_dj = _is_orm_query_start(value, repo, models)
        if is_qstart:
            scoped = _uses(value, state.principals) and _always_in_branch(
                stmt, value, parents, state.principals | {name}
            )
            state.query_vars[name] = (stmt.lineno, scoped, is_dj)
            state.row_vars.pop(name, None)
            return
        state.query_vars.pop(name, None)

        direct = collection_lookups_for(value, state)
        if direct:
            state.row_vars[name] = direct
        elif _filters_by_principal(value, state.principals):
            state.row_vars.pop(name, None)
        else:
            ref_names = {
                n.id for n in ast.walk(value) if isinstance(n, ast.Name) and n.id in state.row_vars
            }
            if ref_names:
                state.row_vars[name] = _dedup_lookups(
                    [lk for rn in sorted(ref_names) for lk in state.row_vars[rn]]
                )
            else:
                state.row_vars.pop(name, None)

    def step_stmts(
        stmts: list[ast.stmt], state: _CollState
    ) -> tuple[list[_Lookup], bool, _CollState]:
        found_returns: list[_Lookup] = []
        cur = state.copy()
        for stmt in stmts:
            if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                continue
            if isinstance(stmt, ast.Return):
                if stmt.value is not None:
                    found_returns.extend(collect_return_lookups(stmt.value, cur))
                return found_returns, True, cur
            if isinstance(stmt, ast.Raise):
                return found_returns, True, cur
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                if _py_name(stmt.value.func).startswith("abort"):
                    return found_returns, True, cur
                handle_execute(stmt, stmt.value, None, cur)
                for var in list(cur.row_vars):
                    if _is_ownership_guard_expr(stmt.value, var, cur.principals):
                        cur.row_vars.pop(var, None)
                continue
            if isinstance(stmt, ast.Assert):
                for var in list(cur.row_vars):
                    if _is_ownership_guard_expr(stmt.test, var, cur.principals):
                        cur.row_vars.pop(var, None)
                continue
            if isinstance(stmt, ast.AugAssign):
                for name in _target_names(stmt.target):
                    cur.invalidate(name)
                continue
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        assign_var(stmt, tgt.id, stmt.value, cur)
                    else:
                        for name in _target_names(tgt):
                            cur.invalidate(name)
                continue
            if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                if isinstance(stmt.target, ast.Name):
                    assign_var(stmt, stmt.target.id, stmt.value, cur)
                else:
                    for name in _target_names(stmt.target):
                        cur.invalidate(name)
                continue
            if isinstance(stmt, ast.If):
                body_ret, body_exit, body_st = step_stmts(stmt.body, cur.copy())
                else_ret, else_exit, else_st = step_stmts(stmt.orelse, cur.copy())
                found_returns.extend(body_ret)
                found_returns.extend(else_ret)
                if body_exit and else_exit:
                    return found_returns, True, cur
                live = []
                if not body_exit:
                    live.append(body_st)
                if not else_exit:
                    live.append(else_st)
                cur = _merge_coll_states(live)
                if body_exit and not else_exit:
                    # `if not (rows check): raise` guards the fallthrough path.
                    for var in list(cur.row_vars):
                        if _is_ownership_guard_expr(stmt.test, var, cur.principals):
                            cur.row_vars.pop(var, None)
                continue
            if isinstance(stmt, ast.For | ast.AsyncFor):
                src_lookups: list[_Lookup] = []
                if isinstance(stmt.iter, ast.Name):
                    if stmt.iter.id in cur.row_vars:
                        src_lookups = list(cur.row_vars[stmt.iter.id])
                    elif stmt.iter.id in cur.query_vars:
                        orig_line, is_scoped, is_dj = cur.query_vars[stmt.iter.id]
                        if is_dj and not is_scoped:
                            src_lookups = [lookup(orig_line, origin_line=orig_line)]
                elif isinstance(stmt.iter, ast.Call):
                    src_lookups = collection_lookups_for(stmt.iter, cur)
                loop_targets = set(_target_names(stmt.target))
                loop_in = cur.copy()
                if src_lookups:
                    for sub in _walk_fn_body(stmt.body):
                        if (
                            isinstance(sub, ast.Expr)
                            and isinstance(sub.value, ast.Call)
                            and isinstance(sub.value.func, ast.Attribute)
                            and sub.value.func.attr == "append"
                            and isinstance(sub.value.func.value, ast.Name)
                            and sub.value.args
                            and _uses(sub.value.args[0], loop_targets)
                        ):
                            dst = sub.value.func.value.id
                            guarded = False
                            cur_child = sub
                            cur_up = parents.get(id(sub))
                            while cur_up is not None and cur_up is not stmt:
                                if (
                                    isinstance(cur_up, ast.If)
                                    and cur_child in cur_up.body
                                    and _is_ownership_filter_test(cur_up.test, cur.principals)
                                ):
                                    guarded = True
                                    break
                                cur_child = cur_up
                                cur_up = parents.get(id(cur_up))
                            if not guarded:
                                loop_in.row_vars.setdefault(dst, []).extend(src_lookups)
                body_ret, body_exit, body_st = step_stmts(stmt.body, loop_in)
                else_ret, else_exit, else_st = step_stmts(stmt.orelse, cur.copy())
                found_returns.extend(body_ret)
                found_returns.extend(else_ret)
                live = [cur]
                if not body_exit:
                    live.append(body_st)
                if not else_exit:
                    live.append(else_st)
                # Preserve appended row_vars from the loop body even when iterating an unscoped list.
                merged = _merge_coll_states(live)
                for k, v in loop_in.row_vars.items():
                    if k not in cur.row_vars:
                        merged.row_vars[k] = _dedup_lookups(merged.row_vars.get(k, []) + v)
                cur = merged
                continue
            if isinstance(stmt, ast.While):
                body_ret, body_exit, body_st = step_stmts(stmt.body, cur.copy())
                else_ret, else_exit, else_st = step_stmts(stmt.orelse, cur.copy())
                found_returns.extend(body_ret)
                found_returns.extend(else_ret)
                live = [cur]
                if not body_exit:
                    live.append(body_st)
                if not else_exit:
                    live.append(else_st)
                cur = _merge_coll_states(live)
                continue
            if isinstance(stmt, ast.Try):
                body_ret, body_exit, body_st = step_stmts(stmt.body, cur.copy())
                found_returns.extend(body_ret)
                live = []
                if not body_exit:
                    if stmt.orelse:
                        or_ret, or_exit, or_st = step_stmts(stmt.orelse, body_st.copy())
                        found_returns.extend(or_ret)
                        if not or_exit:
                            live.append(or_st)
                    else:
                        live.append(body_st)
                for h in stmt.handlers:
                    h_ret, h_exit, h_st = step_stmts(h.body, cur.copy())
                    found_returns.extend(h_ret)
                    if not h_exit:
                        live.append(h_st)
                if stmt.finalbody:
                    base = _merge_coll_states(live) if live else cur.copy()
                    f_ret, f_exit, f_st = step_stmts(stmt.finalbody, base)
                    found_returns.extend(f_ret)
                    if f_exit or not live:
                        return found_returns, True, f_st
                    cur = f_st
                elif not live:
                    return found_returns, True, cur
                else:
                    cur = _merge_coll_states(live)
                continue
            if isinstance(stmt, ast.With | ast.AsyncWith):
                w_ret, w_exit, w_st = step_stmts(stmt.body, cur.copy())
                found_returns.extend(w_ret)
                if w_exit:
                    return found_returns, True, w_st
                cur = w_st
                continue
            if isinstance(stmt, ast.Match):
                live = []
                has_wildcard = False
                for case in stmt.cases:
                    if (
                        isinstance(case.pattern, ast.MatchAs)
                        and case.pattern.pattern is None
                        and case.guard is None
                    ):
                        has_wildcard = True
                    c_ret, c_exit, c_st = step_stmts(case.body, cur.copy())
                    found_returns.extend(c_ret)
                    if not c_exit:
                        live.append(c_st)
                if not has_wildcard:
                    live.append(cur.copy())
                if not live:
                    return found_returns, True, cur
                cur = _merge_coll_states(live)
                continue
        return found_returns, False, cur

    init = _CollState({}, {}, {}, {}, set(principals))
    rets, _, _ = step_stmts(fn.body, init)
    return _dedup_lookups(rets)


def _py_django_class_views(repo: _PyRepo) -> list[Finding]:
    """IDOR in Django's single-object generic views (DetailView, UpdateView,
    DeleteView) and DRF's (ModelViewSet, Retrieve...APIView), plus unscoped
    collection reads in list views (ListView, ListAPIView, ListCreateAPIView):
    the view is reported when `model` or `queryset` names an owned model, the
    view requires a login (LoginRequiredMixin, a login_required class decorator,
    IsAuthenticated in permission_classes or in REST_FRAMEWORK's
    DEFAULT_PERMISSION_CLASSES), no other permission class or permission mixin is on
    it, and neither get_queryset nor get_object (its own or a base's) reads
    `request.user`. Bases are followed by name."""
    if not repo.django_files:
        return []
    classes = repo.class_defs
    default_login = _drf_default_login(repo)
    out = []
    # Group class locators by file so _LazyTrees stays warm instead of thrashing.
    by_file: dict[str, list[tuple[int, str]]] = {}
    for cname, found in classes.items():
        for rel, lineno, _ in found:
            by_file.setdefault(rel, []).append((lineno, cname))
    for rel in sorted(by_file):
        for lineno, cname in sorted(by_file[rel]):
            cls = repo.trees.node(rel, lineno, cname, True)
            if cls is None:
                continue
            chain = _py_class_chain(repo, rel, cls)
            names = {_py_name(b) for _, c in chain for b in c.bases}
            is_single = bool(names & DJANGO_SINGLE)
            is_list = bool(names & DJANGO_LIST)
            if not is_single and not is_list:
                continue
            attrs = {}  # first definition along the chain wins, as in Python
            methods = {}
            for c_rel, c in chain:
                for item in c.body:
                    if isinstance(item, ast.Assign) and isinstance(item.targets[0], ast.Name):
                        attrs.setdefault(item.targets[0].id, (c_rel, item))
                    elif isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                        methods.setdefault(item.name, item)
            source = attrs.get("queryset") or attrs.get("model")
            if source is None or not _py_chain_names_model(repo, source[1].value):
                continue
            perms = attrs.get("permission_classes")
            # Each listed class by its last name (`permissions.IsAuthenticated`).
            listed = getattr(perms[1].value, "elts", None) if perms else []
            perm_names = {_py_name(e) for e in listed} if listed is not None else {"?"}
            if names & DJANGO_GATES or perm_names - DRF_LOGIN - {"AllowAny"}:
                continue  # a permission check of its own
            login = (
                names & DJANGO_LOGIN
                or perm_names & DRF_LOGIN
                or any(PY_LOGIN.search(_py_name(d)) for _, c in chain for d in c.decorator_list)
                or (not perms and names & (DRF_VIEWS | DRF_LIST_VIEWS) and default_login)
            )
            if not login:
                continue
            if is_single and not any(
                _reads_request_user(m) for k, m in methods.items() if k in SCOPING
            ):
                s_rel, s_item = source
                look = _Lookup(s_rel, s_item.lineno, repo.lines[s_rel][s_item.lineno - 1].strip())
                step = FlowStep(
                    file=rel,
                    line=cls.lineno,
                    snippet=repo.lines[rel][cls.lineno - 1].strip(),
                    kind=StepKind.source,
                    note="the URL's pk picks the record this view shows or changes",
                )
                message = (
                    f"{cls.name}: any logged-in user can reach another user's record. The view "
                    "looks it up by the pk in the URL, and neither get_queryset nor get_object "
                    "limits it to the caller's records."
                )
                out.append(_idor_finding(step, look, message))
            if is_list and not (
                "get_queryset" in methods and _reads_request_user(methods["get_queryset"])
            ):
                s_rel, s_item = source
                look = _Lookup(s_rel, s_item.lineno, repo.lines[s_rel][s_item.lineno - 1].strip())
                step = FlowStep(
                    file=rel,
                    line=cls.lineno,
                    snippet=repo.lines[rel][cls.lineno - 1].strip(),
                    kind=StepKind.source,
                    note="login-only list view returns rows of an owned model",
                )
                message = (
                    f"{cls.name}: any logged-in user can list another user's records. The view "
                    "returns rows of an owned model, and get_queryset does not limit them to "
                    "the caller's records."
                )
                out.append(_collection_finding(step, look, message))
    return out


def _reads_request_user(fn) -> bool:
    """Whether fn reads `request.user` or `self.request.user`."""
    return any(
        isinstance(n, ast.Attribute) and n.attr == "user" and _py_name(n.value) == "request"
        for n in ast.walk(fn)
    )


def _py_class_chain(repo: _PyRepo, rel: str, cls: ast.ClassDef) -> list:
    """A class and its repo bases, by name, in lookup order (a few deep)."""
    chain, todo = [(rel, cls)], [(cls, 0)]
    while todo:
        c, depth = todo.pop(0)
        if depth >= MAX_HELPER_DEPTH:
            continue
        for b in c.bases:
            for b_rel, parent in repo.iter_classes(_py_name(b)):
                if (b_rel, parent) not in chain:
                    chain.append((b_rel, parent))
                    todo.append((parent, depth + 1))
    return chain


def _py_chain_names_model(repo: _PyRepo, expr) -> bool:
    return any(isinstance(n, ast.Name) and n.id in repo.models for n in ast.walk(expr))


def _drf_default_login(repo: _PyRepo) -> bool:
    """Whether REST_FRAMEWORK's DEFAULT_PERMISSION_CLASSES, in any module, is
    IsAuthenticated alone (so a DRF view with no permission_classes requires a login)."""
    for rel in sorted(repo.drf_settings_files):
        tree = repo.trees[rel]
        for node in tree.body:
            if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict)):
                continue
            if not any(isinstance(t, ast.Name) and t.id == "REST_FRAMEWORK" for t in node.targets):
                continue
            for k, v in zip(node.value.keys, node.value.values, strict=True):
                if _py_str(k) == "DEFAULT_PERMISSION_CLASSES" and isinstance(
                    v, ast.List | ast.Tuple
                ):
                    names = {_py_str(e).rsplit(".", 1)[-1] for e in v.elts}
                    return bool(names) and names <= DRF_LOGIN
    return False


def _is_body_container(expr) -> bool:
    if isinstance(expr, ast.Await):
        expr = expr.value
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or) and expr.values:
        return _is_body_container(expr.values[0])
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr in ("get_json", "json")
        and isinstance(expr.func.value, ast.Name)
        and expr.func.value.id == "request"
    ):
        return True
    return (
        isinstance(expr, ast.Attribute)
        and expr.attr in BODY_CONTAINERS
        and isinstance(expr.value, ast.Name)
        and expr.value.id == "request"
    )


def _is_body_id_read(
    expr,
    body_vars: set[str],
    model_params: set[str],
    checked_ids: set[str] | frozenset = frozenset(),
) -> bool:
    if isinstance(expr, ast.Subscript):
        holder, key = expr.value, expr.slice
    elif (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "get"
        and expr.args
    ):
        holder, key = expr.func.value, expr.args[0]
    else:
        return (
            isinstance(expr, ast.Attribute)
            and isinstance(expr.value, ast.Name)
            and expr.value.id in model_params
            and f"{expr.value.id}.{expr.attr}" not in checked_ids
            and bool(BODY_ID_KEY.search(expr.attr))
        )
    if _is_body_container(holder) or (isinstance(holder, ast.Name) and holder.id in body_vars):
        k = _py_str(key)
        return bool(k and BODY_ID_KEY.search(k))
    return False


def _is_body_id_or_fallback(expr, body_vars: set[str], model_params: set[str]) -> bool:
    if _is_body_id_read(expr, body_vars, model_params):
        return True
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        return any(_is_body_id_read(v, body_vars, model_params) for v in expr.values)
    if isinstance(expr, ast.IfExp):
        return _is_body_id_read(expr.body, body_vars, model_params) or _is_body_id_read(
            expr.orelse, body_vars, model_params
        )
    return False


def _walk_fn_body(stmts: list[ast.stmt]):
    """Yield statements in source order within a function body, skipping nested defs/classes."""
    for stmt in stmts:
        if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        yield stmt
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, attr, None)
            if isinstance(sub, list) and sub and isinstance(sub[0], ast.stmt):
                yield from _walk_fn_body(sub)
        for handler in getattr(stmt, "handlers", ()):
            yield from _walk_fn_body(handler.body)
        for case in getattr(stmt, "cases", ()):
            yield from _walk_fn_body(case.body)


def _py_body_ids(
    fn, model_params: set[str], principals: set[str]
) -> tuple[set[str], set[str], set[str], bool]:
    """Seed IDs read from the request body/query/form or FastAPI body-model attributes,
    including caller-is-fallback forms (`owner = request.args.get("owner") or user.id`).
    Returns `(ids, body_id_vars, body_vars, has_inline_id)`."""
    body_vars: set[str] = set()
    ids: set[str] = set()
    body_id_vars: set[str] = set()
    has_inline_id = False
    for stmt in _walk_fn_body(fn.body):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, value = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target, value = stmt.target, stmt.value
        else:
            target = value = None
        if isinstance(target, ast.Name) and target.id not in principals and value is not None:
            if _is_body_container(value):
                body_vars.add(target.id)
            elif _is_body_id_or_fallback(value, body_vars, model_params):
                ids.add(target.id)
                body_id_vars.add(target.id)
                body_vars.discard(target.id)
            else:
                body_vars.discard(target.id)
        for node in ast.walk(stmt):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id in model_params
                and BODY_ID_KEY.search(node.attr)
            ):
                ids.add(f"{node.value.id}.{node.attr}")
            elif not has_inline_id and _is_body_id_read(node, body_vars, model_params):
                has_inline_id = True
    return ids, body_id_vars, body_vars, has_inline_id


def _chain_filter_nodes(node: ast.AST) -> list[ast.AST]:
    """Return AST nodes inside filter/lookup calls of a query chain, excluding write
    payload arguments of `.values(...)` / `.update(...)`."""
    nodes: list[ast.AST] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Call):
        mname = _py_name(cur.func)
        if mname not in ("values", "update") or (
            mname == "update" and not isinstance(cur.func, ast.Attribute)
        ):
            nodes.extend(cur.args)
            nodes.extend(kw.value for kw in cur.keywords)
        cur = cur.func.value if isinstance(cur.func, ast.Attribute) else None
    return nodes


def _uses_body_id_or_principal(
    node,
    ids: set[str],
    principals: set[str],
    body_vars: set[str],
    model_params: set[str],
    checked_ids: set[str] | frozenset = frozenset(),
) -> tuple[bool, bool]:
    """`(uses_id, uses_principal)` for a query call, treating caller-is-fallback
    expressions (`or`, `if/else`, `.get(k, default)`) as untrusted IDs and ignoring
    audit-column write payloads in `.values(...)` / `.update(...)` for principal checks."""
    skip_fallback: set[int] = set()
    inline_id = False
    for n in ast.walk(node):
        if (
            isinstance(n, ast.BoolOp)
            and isinstance(n.op, ast.Or)
            and any(_is_body_id_read(v, body_vars, model_params, checked_ids) for v in n.values)
        ):
            inline_id = True
            for v in n.values:
                if not _is_body_id_read(v, body_vars, model_params, checked_ids):
                    skip_fallback.update(id(sub) for sub in ast.walk(v))
        elif isinstance(n, ast.IfExp) and (
            _is_body_id_read(n.body, body_vars, model_params, checked_ids)
            or _is_body_id_read(n.orelse, body_vars, model_params, checked_ids)
        ):
            inline_id = True
            for branch in (n.body, n.orelse):
                if not _is_body_id_read(branch, body_vars, model_params, checked_ids):
                    skip_fallback.update(id(sub) for sub in ast.walk(branch))
        elif (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "get"
            and n.args
            and _is_body_id_read(n, body_vars, model_params, checked_ids)
        ):
            inline_id = True
            if len(n.args) >= 2:
                skip_fallback.update(id(sub) for sub in ast.walk(n.args[1]))
            for kw in n.keywords:
                if kw.arg == "default":
                    skip_fallback.update(id(sub) for sub in ast.walk(kw.value))
        elif _is_body_id_read(n, body_vars, model_params, checked_ids):
            inline_id = True
    filter_nodes = _chain_filter_nodes(node)
    principal_nodes = [
        sub
        for fnode in filter_nodes
        for sub in ast.walk(fnode)
        if _is_principal_node(sub, principals)
    ]
    uses_id = inline_id or _uses(node, ids)
    uses_principal = any(id(n) not in skip_fallback for n in principal_nodes)
    return uses_id, uses_principal


def _unwrap_await(expr):
    while isinstance(expr, ast.Await):
        expr = expr.value
    return expr


def _assign_target_value(stmt):
    """Return `(target, value)` for a single-target Assign or AnnAssign with value, else `(None, None)`."""
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        return stmt.targets[0], stmt.value
    if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        return stmt.target, stmt.value
    return None, None


IDOR_CHAIN_TAILS = frozenset(
    [
        "delete",
        "update",
        "values",
        "returning",
        "limit",
        "offset",
        "with_for_update",
        "options",
        "order_by",
    ]
)
IDOR_FILTER_HEADS = frozenset(
    [
        "filter",
        "filter_by",
        "where",
        "get",
        "get_or_404",
        "get_object_or_404",
        "select",
    ]
)


def _py_lookups(
    repo: _PyRepo,
    rel: str,
    fn,
    ids: set,
    principals: set,
    depth: int,
    models: frozenset = frozenset(),
    body_id_vars: frozenset | set = frozenset(),
    body_vars: frozenset | set = frozenset(),
    model_params: frozenset | set = frozenset(),
    visiting: frozenset[tuple[str, int]] = frozenset(),
):
    """(open, returned, shape): the unscoped lookups keyed by `ids` in fn and in the
    repo functions it passes them to (by name, a few calls deep), those of them fn
    returns, and for a returned tuple, which element holds which lookups' record or
    owner check {index: ("record" | "check", lookups)}. A lookup is scoped when a
    principal value is in its query, or a principal value is compared with the record
    in a test that ends the request, directly or through a flag set from such a
    comparison (`allowed = note.owner_id == user.id`), also one a callee returns."""
    fn_key = (rel, fn.lineno)
    if fn_key in visiting:
        return [], [], {}
    visiting = visiting | {fn_key}
    ids, principals = set(ids), set(principals)
    records: dict[str, list[_Lookup]] = {}  # variable -> the lookups it holds
    checks: dict[str, list[_Lookup]] = {}  # flag variable -> the lookups it checks
    open_: list[_Lookup] = []
    returned: list[_Lookup] = []
    statements = [n for n in ast.walk(fn) if isinstance(n, ast.stmt)]
    statements.sort(key=lambda n: (n.lineno, n.col_offset))
    body_vars_set = set(body_vars)
    model_params_set = set(model_params)
    for stmt in statements:
        target, raw_val = _assign_target_value(stmt)
        if target is None or raw_val is None:
            continue
        val = _unwrap_await(raw_val)
        if isinstance(target, ast.Name):
            if isinstance(val, ast.Compare | ast.BoolOp | ast.UnaryOp):
                continue  # a flag, not a value of the caller
            if target.id in body_id_vars and _is_body_id_or_fallback(
                val, body_vars_set, model_params_set
            ):
                continue  # caller-is-fallback id stays an untrusted id
            if _uses(val, principals):
                principals.add(target.id)
            elif _uses(val, ids) and not _py_chain_lookup(repo, val, models):
                ids.add(target.id)
        elif isinstance(target, ast.Tuple) and _uses(val, principals):
            # `check, rw = _get_check_for_user(request, code)`
            principals |= {e.id for e in target.elts if isinstance(e, ast.Name)}
    # A check of the id itself against the caller that ends the request scopes it
    # (`if current_user().id != id: abort(403)` before the lookup).
    checked_ids: set[str] = set()
    for node in ast.walk(fn):
        ends = isinstance(node, ast.If) and (_py_ends(node.body) or _py_ends(node.orelse))
        if (ends or isinstance(node, ast.Assert)) and _uses(node.test, principals):
            removed = {i for i in ids if _uses(node.test, {i})}
            checked_ids |= removed
            ids -= removed
    parents = {id(c): p for p in ast.walk(fn) for c in ast.iter_child_nodes(p)}
    # The whole `db.query(M).filter_by(...).first()` chain is one lookup: its outer call.
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
    nested = {id(c) for p in calls for c in ast.walk(p) if c is not p and isinstance(c, ast.Call)}
    for node in calls:
        if _py_chain_lookup(repo, node, models):
            if id(node) not in nested:
                has_id, has_principal = _uses_body_id_or_principal(
                    node, ids, principals, body_vars_set, model_params_set, checked_ids
                )
                if has_id and not has_principal:
                    open_.append(
                        _Lookup(rel, node.lineno, repo.lines[rel][node.lineno - 1].strip())
                    )
        elif depth < MAX_HELPER_DEPTH:
            inner = _py_callee_lookups(
                repo, rel, node, ids, principals, depth, models, fn, model_params, visiting
            )
            if inner is not None:
                open_ += inner[0]
                parent = parents.get(id(node))
                while isinstance(parent, ast.Await):
                    parent = parents.get(id(parent))
                if isinstance(parent, ast.Return) and _unwrap_await(parent.value) is node:
                    returned += inner[1]
                elif parent is not None:
                    target, raw_val = _assign_target_value(parent)
                    if target is not None and _unwrap_await(raw_val) is node:
                        if isinstance(target, ast.Name):
                            records.setdefault(target.id, []).extend(inner[1])
                        elif isinstance(target, ast.Tuple):
                            # `note, allowed = fetch_checked(...)`
                            for i, elt in enumerate(target.elts):
                                kind, held = inner[2].get(i, ("", []))
                                if isinstance(elt, ast.Name) and held:
                                    into = records if kind == "record" else checks
                                    into.setdefault(elt.id, []).extend(held)
    # Track per-variable lookups in statement order so reusing `stmt` does not
    # retroactively suppress an earlier unscoped query, and propagate through
    # `row = await session.scalar(stmt)` / `res = await session.execute(stmt)` /
    # `row = res.scalar_one_or_none()` and `scoped = base.where(...)`.
    active_stmt: dict[str, list[_Lookup]] = {}
    exec_vars: set[str] = set()
    open_by_line = {(o.file, o.line): o for o in open_}
    for stmt in statements:
        target, raw_val = _assign_target_value(stmt)
        if target is None or raw_val is None:
            if isinstance(stmt, ast.Expr):
                ev = _unwrap_await(stmt.value)
                if isinstance(ev, ast.Call) and _py_name(ev.func) in (
                    "execute",
                    "exec",
                    "scalar",
                    "scalars",
                ):
                    for arg in ev.args:
                        if isinstance(arg, ast.Name) and arg.id in active_stmt:
                            exec_vars.add(arg.id)
            continue
        val = _unwrap_await(raw_val)
        if isinstance(target, ast.Name):
            held_here = (
                [open_by_line[(rel, val.lineno)]]
                if (rel, val.lineno) in open_by_line and _py_chain_lookup(repo, val, models)
                else []
            )
            if held_here:
                records.setdefault(target.id, []).extend(held_here)
                active_stmt[target.id] = list(held_here)
                continue
            if isinstance(val, ast.Call):
                root_expr, attrs = _chain_root_info(val)
                cname = _py_name(val.func)
                # Two-line refinement: `stmt = stmt.where(M.owner_id == user.id)` or
                # `scoped = base.where(M.owner_id == user.id)` before execution.
                if (
                    isinstance(root_expr, ast.Name)
                    and root_expr.id in active_stmt
                    and root_expr.id not in exec_vars
                    and any(a in ("where", "filter", "filter_by") for a in attrs)
                ):
                    filter_nodes = _chain_filter_nodes(val)
                    has_filter_principal = any(
                        _uses(fnode, principals - {root_expr.id, target.id})
                        for fnode in filter_nodes
                    )
                    if has_filter_principal and _always_in_branch(
                        stmt, val, parents, principals | records.keys() | checks.keys()
                    ):
                        scoped_held = active_stmt[root_expr.id]
                        open_ = [o for o in open_ if o not in scoped_held]
                        returned = [o for o in returned if o not in scoped_held]
                        active_stmt.pop(target.id, None)
                    else:
                        active_stmt[target.id] = list(active_stmt[root_expr.id])
                    continue
                # `row = await session.scalar(stmt)` / `res = await session.execute(stmt)`
                if cname in ("scalar", "scalars", "execute", "exec"):
                    propagated: list[_Lookup] = []
                    for arg in val.args:
                        if isinstance(arg, ast.Name) and arg.id in active_stmt:
                            propagated.extend(active_stmt[arg.id])
                            exec_vars.add(arg.id)
                    if propagated:
                        records.setdefault(target.id, []).extend(propagated)
                        active_stmt[target.id] = propagated
                        continue
                # `row = res.scalar_one_or_none()` / `res.first()`
                if (
                    isinstance(root_expr, ast.Name)
                    and root_expr.id in active_stmt
                    and cname
                    in ("scalar_one", "scalar_one_or_none", "one", "one_or_none", "first", "all")
                ):
                    propagated = list(active_stmt[root_expr.id])
                    records.setdefault(target.id, []).extend(propagated)
                    active_stmt[target.id] = propagated
                    continue
        if isinstance(stmt, ast.Return):
            continue
    for parent in ast.walk(fn):
        if isinstance(parent, ast.Return) and parent.value is not None:
            rval = _unwrap_await(parent.value)
            names = {n.id for n in ast.walk(rval) if isinstance(n, ast.Name)}
            returned += [o for o in open_ if (o.file, o.line) == (rel, rval.lineno)]
            returned += [o for v in names & records.keys() for o in records[v]]
    # A flag set from a comparison of a record with the caller checks that record.
    for node in ast.walk(fn):
        target, raw_val = _assign_target_value(node)
        if isinstance(target, ast.Name) and raw_val is not None:
            val = _unwrap_await(raw_val)
            related = principals | records.keys() | checks.keys()
            if _always(node, val, parents, related):
                for var, held in records.items():
                    if _uses(val, {var}) and _uses(val, principals - {var}):
                        checks.setdefault(target.id, []).extend(held)
    # A check on the record and the caller that can end the request scopes the record:
    # an if with either branch ending it, an assert, or a check call given both
    # (`ensure_owner(note, user)`, `authorize(user, note)`).
    for node in ast.walk(fn):
        ends = isinstance(node, ast.If) and (_py_ends(node.body) or _py_ends(node.orelse))
        if ends or isinstance(node, ast.Assert):
            check = node.test
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            name = _py_name(node.value.func)
            if not (PREDICATE & set(_words(name)) or PRIV_CALL.search(name)):
                continue
            check = node.value
        elif (
            isinstance(node, ast.Call)
            and _py_name(node.func) in RAISING_LOOKUPS
            and _py_chain_lookup(repo, node, models)
            and _uses(node, principals)
        ):
            # A lookup that raises unless the caller belongs to the record:
            # get_object_or_404(Member, project=project, user=request.user).
            check = node
        else:
            continue
        if not _always(node, check, parents, principals | records.keys() | checks.keys()):
            continue  # only on some paths: `if mode == "strict": check`
        # The record's own variable is never the caller (`if note is None: return`).
        scoped = [
            h for v, h in records.items() if _uses(check, {v}) and _uses(check, principals - {v})
        ]
        scoped += [h for v, h in checks.items() if _uses(check, {v})]
        for held in scoped:
            open_ = [o for o in open_ if o not in held]
            returned = [o for o in returned if o not in held]
    shape: dict[int, tuple[str, list[_Lookup]]] = {}
    for node in ast.walk(fn):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Tuple):
            for i, elt in enumerate(node.value.elts):
                for kind, found in (("record", records), ("check", checks)):
                    held = [o for v, h in found.items() if _uses(elt, {v}) for o in h]
                    if held:
                        shape.setdefault(i, (kind, []))[1].extend(held)
    return open_, [o for o in returned if o in open_], shape


def _always(node, expr, parents: dict, related: set) -> bool:
    """Whether a check runs on every path: no enclosing if whose test is about
    something other than the record or the caller (`if mode == "strict":`), no
    enclosing loop, and no `a and b` in it with a part about something else
    (`enforce and note.owner_id != user.id`)."""
    for b in ast.walk(expr):
        if isinstance(b, ast.BoolOp) and isinstance(b.op, ast.And):
            if not all(_uses(v, related) for v in b.values):
                return False
    child, up = node, parents.get(id(node))
    while up is not None:
        # A loop's body may not run; its header (a for's iterable, a while's test) does.
        if isinstance(up, ast.For | ast.AsyncFor) and child is not up.iter:
            return False
        if isinstance(up, ast.While) and child is not up.test:
            return False
        if isinstance(up, ast.If) and child is not up.test and not _uses(up.test, related):
            return False
        child, up = up, parents.get(id(up))
    return True


def _py_ends(stmts: list) -> bool:
    """Whether statements end the request: raise, return or abort()."""
    return any(
        isinstance(n, ast.Raise | ast.Return)
        or (isinstance(n, ast.Call) and _py_name(n.func).startswith("abort"))
        for stmt in stmts
        for n in ast.walk(stmt)
    )


def _py_callee_lookups(
    repo: _PyRepo,
    rel: str,
    call,
    ids: set,
    principals: set,
    depth: int,
    models: frozenset,
    caller=None,
    model_params: set | frozenset = frozenset(),
    visiting: frozenset[tuple[str, int]] = frozenset(),
):
    """The lookups of a repo function called with a request id (or body-model param),
    by name: (open, returned, shape) as _py_lookups gives them, or None when the call
    passes no id/body-model or names no repo function. The arguments are matched to its
    parameters by position and keyword; a parameter given a model class is that model
    inside (a generic `_by_id(Memo, memo_id)` helper). A method call is followed only
    into the methods of its receiver's class (_py_method_candidates)."""
    if not _uses(call, ids | set(model_params)):
        return None
    locators = _py_method_candidate_locators(
        repo, rel, call, caller, list(repo.funcs.get(_py_name(call.func), ()))
    )
    if not locators:
        return None
    found = []
    for f_rel, f_lineno, def_name in locators:
        f = repo.trees.node(f_rel, f_lineno, def_name, False)
        if f is not None:
            found.append((f_rel, f))
    if not found:
        return None
    open_, returned, shape = [], [], {}
    for f_rel, f in found:
        params = [a.arg for a, _ in _py_params(f)]
        if params[:1] in (["self"], ["cls"]) and isinstance(call.func, ast.Attribute):
            params = params[1:]
        bound = {params[i]: a for i, a in enumerate(call.args) if i < len(params)}
        bound |= {k.arg: k.value for k in call.keywords if k.arg in params}
        f_ids = {p for p, a in bound.items() if _uses(a, ids)}
        f_principals = {p for p, a in bound.items() if _uses(a, principals)} | FLASK_PRINCIPALS
        f_models = frozenset(
            p for p, a in bound.items() if isinstance(a, ast.Name) and a.id in repo.models | models
        )
        f_model_params = frozenset(
            p for p, a in bound.items() if isinstance(a, ast.Name) and a.id in model_params
        )
        f_body_ids, f_body_id_vars, f_body_vars, f_has_inline = (
            _py_body_ids(f, set(f_model_params), f_principals)
            if f_model_params
            else (set(), set(), set(), False)
        )
        f_ids |= f_body_ids
        if not (f_ids or f_has_inline or f_model_params):
            continue
        got = _py_lookups(
            repo,
            f_rel,
            f,
            f_ids,
            f_principals,
            depth + 1,
            f_models,
            body_id_vars=f_body_id_vars,
            body_vars=f_body_vars,
            model_params=f_model_params,
            visiting=visiting,
        )
        if f_models:
            # The call that names the model picks the record: report the lookup there,
            # so each caller of a generic helper is its own finding.
            here = _Lookup(rel, call.lineno, repo.lines[rel][call.lineno - 1].strip())
            got = (
                [here] if got[0] else [],
                [here] if got[1] else [],
                {i: (k, [here]) for i, (k, held) in got[2].items() if held},
            )
        open_ += got[0]
        returned += got[1]
        for i, (kind, held) in got[2].items():
            shape.setdefault(i, (kind, []))[1].extend(held)
    return open_, returned, shape


def _classes_from_binding(
    repo: _PyRepo, node: ast.AST, param_classes: dict[str, set[str]] | None = None
) -> set[str]:
    """Resolve repo class names from an Assign or AnnAssign (including value-less
    `x: Cls` and `self.x = param` where `param` is annotated)."""
    found: set[str] = set()
    raw_val = None
    if isinstance(node, ast.AnnAssign):
        c = _py_classes_for(repo, node.annotation)
        if c:
            found |= c
        raw_val = node.value
    elif isinstance(node, ast.Assign) and len(node.targets) == 1:
        raw_val = node.value
    if raw_val is not None:
        val = _unwrap_await(raw_val)
        if isinstance(val, ast.Call) and _py_name(val.func) in repo.class_defs:
            found.add(_py_name(val.func))
        elif isinstance(val, ast.Name) and param_classes and val.id in param_classes:
            found |= param_classes[val.id]
    return found


def _py_self_attr_classes(repo: _PyRepo, owner_cls: str, attr: str) -> set[str] | None:
    """Resolve `self.<attr>`'s repo class(es) from annotations, constructor params, or
    `self.<attr> = Cls(...)` on `owner_cls` or its base classes (cached on `_PyRepo`)."""
    cache_key = (owner_cls, attr)
    if cache_key in repo.self_attr_cache:
        return repo.self_attr_cache[cache_key]
    found: set[str] = set()
    for cname in sorted(_py_with_bases(repo, {owner_cls})):
        for _, cls in repo.iter_classes(cname):
            for item in cls.body:
                if (
                    isinstance(item, ast.AnnAssign)
                    and isinstance(item.target, ast.Name)
                    and item.target.id == attr
                ):
                    found |= _classes_from_binding(repo, item)
                elif isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
                    pclasses = {
                        arg.arg: c
                        for arg, _ in _py_params(item)
                        if arg.annotation is not None
                        and (c := _py_classes_for(repo, arg.annotation))
                    }
                    for node in _py_own_nodes(item):
                        target = (
                            node.target
                            if isinstance(node, ast.AnnAssign)
                            else node.targets[0]
                            if isinstance(node, ast.Assign) and len(node.targets) == 1
                            else None
                        )
                        if (
                            isinstance(target, ast.Attribute)
                            and isinstance(target.value, ast.Name)
                            and target.value.id == "self"
                            and target.attr == attr
                        ):
                            found |= _classes_from_binding(repo, node, pclasses)
    result = found or None
    repo.self_attr_cache[cache_key] = result
    return result


def _py_method_candidate_locators(repo: _PyRepo, rel: str, call, caller, found: list) -> list:
    """Filter candidate `(rel, lineno, def_name)` locators before parsing any file."""
    if not found:
        return []
    methods = [(r, ln, dn) for r, ln, dn in found if (r, ln) in repo.method_class]
    plain = [(r, ln, dn) for r, ln, dn in found if (r, ln) not in repo.method_class]
    if isinstance(call.func, ast.Name):
        own = [(r, ln, dn) for r, ln, dn in plain if r == rel]
        if own:
            return own
        target = repo.imports.get(rel, {}).get(call.func.id)
        if target is None:
            return plain
        # imported: only from that module, so none for a library's function
        module = target.rsplit(".", 1)[0]
        return [(r, ln, dn) for r, ln, dn in plain if _same_module(repo.modules.get(r, ""), module)]
    if not isinstance(call.func, ast.Attribute):
        return []
    receiver = call.func.value
    # A function outside a class runs from an attribute call only on a module the
    # caller imports (`repo.fetch(db, i)`), and only from that module: `ledger.get(i)`
    # on an object is never the module-level `get`.
    dotted = _dotted(receiver)
    root = repo.imports.get(rel, {}).get(dotted[0]) if dotted else None
    module = ".".join([root, *dotted[1:]]) if root is not None else ""
    plain = [(r, ln, dn) for r, ln, dn in plain if _same_module(repo.modules.get(r, ""), module)]
    if not methods:
        return plain
    allowed = None
    if isinstance(receiver, ast.Call) and _py_name(receiver.func) in repo.class_defs:
        allowed = {_py_name(receiver.func)}
    elif (
        isinstance(receiver, ast.Name)
        and receiver.id in ("self", "cls")
        and caller is not None
        and (rel, caller.lineno) in repo.method_class
    ):
        allowed = {repo.method_class[(rel, caller.lineno)]}
    elif (
        isinstance(receiver, ast.Attribute)
        and isinstance(receiver.value, ast.Name)
        and receiver.value.id == "self"
        and caller is not None
        and (rel, caller.lineno) in repo.method_class
    ):
        allowed = _py_self_attr_classes(
            repo, repo.method_class[(rel, caller.lineno)], receiver.attr
        )
    elif isinstance(receiver, ast.Name) and caller is not None:
        for arg, _ in _py_params(caller):
            if arg.arg == receiver.id and arg.annotation is not None:
                allowed = _py_classes_for(repo, arg.annotation)
        # `shelf = Shelf(conn)` or `shelf: Shelf` in the caller, then `shelf.get(i)`
        for n in _py_own_nodes(caller):
            target = (
                n.target
                if isinstance(n, ast.AnnAssign)
                else n.targets[0]
                if isinstance(n, ast.Assign) and len(n.targets) == 1
                else None
            )
            if isinstance(target, ast.Name) and target.id == receiver.id:
                c = _classes_from_binding(repo, n)
                if c:
                    allowed = (allowed or set()) | c
    if allowed is not None:
        if len(allowed) == 1:
            root_cls = next(iter(allowed))
            for cname in _py_base_chain(repo, root_cls):
                hits = [
                    (r, ln, dn) for r, ln, dn in methods if repo.method_class.get((r, ln)) == cname
                ]
                if hits:
                    return plain + hits
        allowed = _py_with_bases(repo, allowed)  # a method it inherits runs too
    if allowed is None:
        owners = {
            repo.method_class[(r, ln)] for r, ln, _ in methods if (r, ln) in repo.method_class
        }
        return plain + (methods if len(owners) == 1 else [])
    return plain + [
        (r, ln, dn) for r, ln, dn in methods if repo.method_class.get((r, ln)) in allowed
    ]


def _py_method_candidates(repo: _PyRepo, rel: str, call, caller, found: list) -> list:
    """The functions a call by this name may run, narrowed so one file's helper or one
    class's method does not stand for every other by the same name (`store.get(id)`
    matched to every class's `get` reports other classes' lookups).

    A bare-name call (`_found(...)`) runs the function of that name in the caller's
    file; else, when the name is imported, the one in that module (none for a library);
    else any. A method runs only in the receiver's class: `self`/`cls` on the enclosing
    class, `self.<attr>` assigned or annotated with a repo class, one the caller
    annotates (`vault: Vault`, or an Annotated alias of it) or builds (`Shelf(conn).get(i)`,
    or `shelf = Shelf(conn)` first), with the classes it inherits from; for a
    typing.Protocol, in any class defining all its methods. With none of these, only
    when one class alone defines a method by that name."""
    if not found:
        return []
    methods = [(r, f) for r, f in found if (r, f.lineno) in repo.method_class]
    plain = [(r, f) for r, f in found if (r, f.lineno) not in repo.method_class]
    if isinstance(call.func, ast.Name):
        own = [(r, f) for r, f in plain if r == rel]
        if own:
            return own
        target = repo.imports.get(rel, {}).get(call.func.id)
        if target is None:
            return plain
        # imported: only from that module, so none for a library's function
        module = target.rsplit(".", 1)[0]
        return [(r, f) for r, f in plain if _same_module(repo.modules.get(r, ""), module)]
    if not isinstance(call.func, ast.Attribute):
        return []
    receiver = call.func.value
    # A function outside a class runs from an attribute call only on a module the
    # caller imports (`repo.fetch(db, i)`), and only from that module: `ledger.get(i)`
    # on an object is never the module-level `get`.
    dotted = _dotted(receiver)
    root = repo.imports.get(rel, {}).get(dotted[0]) if dotted else None
    module = ".".join([root, *dotted[1:]]) if root is not None else ""
    plain = [(r, f) for r, f in plain if _same_module(repo.modules.get(r, ""), module)]
    if not methods:
        return plain
    allowed = None
    if isinstance(receiver, ast.Call) and _py_name(receiver.func) in repo.class_defs:
        allowed = {_py_name(receiver.func)}
    elif (
        isinstance(receiver, ast.Name)
        and receiver.id in ("self", "cls")
        and caller is not None
        and (rel, caller.lineno) in repo.method_class
    ):
        allowed = {repo.method_class[(rel, caller.lineno)]}
    elif (
        isinstance(receiver, ast.Attribute)
        and isinstance(receiver.value, ast.Name)
        and receiver.value.id == "self"
        and caller is not None
        and (rel, caller.lineno) in repo.method_class
    ):
        allowed = _py_self_attr_classes(
            repo, repo.method_class[(rel, caller.lineno)], receiver.attr
        )
    elif isinstance(receiver, ast.Name) and caller is not None:
        for arg, _ in _py_params(caller):
            if arg.arg == receiver.id and arg.annotation is not None:
                allowed = _py_classes_for(repo, arg.annotation)
        # `shelf = Shelf(conn)` or `shelf: Shelf` in the caller, then `shelf.get(i)`
        for n in _py_own_nodes(caller):
            target = (
                n.target
                if isinstance(n, ast.AnnAssign)
                else n.targets[0]
                if isinstance(n, ast.Assign) and len(n.targets) == 1
                else None
            )
            if isinstance(target, ast.Name) and target.id == receiver.id:
                c = _classes_from_binding(repo, n)
                if c:
                    allowed = (allowed or set()) | c
    if allowed is not None:
        # Walk bases in declared BFS order and prefer the most-derived override when
        # a single concrete receiver class is known.
        if len(allowed) == 1:
            root_cls = next(iter(allowed))
            for cname in _py_base_chain(repo, root_cls):
                hits = [(r, f) for r, f in methods if repo.method_class.get((r, f.lineno)) == cname]
                if hits:
                    return plain + hits
        allowed = _py_with_bases(repo, allowed)  # a method it inherits runs too
    if allowed is None:
        owners = {
            repo.method_class[(r, f.lineno)]
            for r, f in methods
            if (r, f.lineno) in repo.method_class
        }
        return plain + (methods if len(owners) == 1 else [])
    return plain + [(r, f) for r, f in methods if repo.method_class.get((r, f.lineno)) in allowed]


def _py_classes_for(repo: _PyRepo, annotation) -> set | None:
    """The repo classes a value annotated so may be: the class, and for a Protocol each
    class defining all of its methods. None when the annotation names no repo class."""
    if isinstance(annotation, ast.Name) and annotation.id in repo.type_aliases:
        annotation = repo.type_aliases[annotation.id]  # `VaultDep = Annotated[Vault, ...]`
    if isinstance(annotation, ast.Subscript) and _py_name(annotation.value) == "Annotated":
        first = annotation.slice.elts[0] if isinstance(annotation.slice, ast.Tuple) else None
        annotation = first
    name = _py_name(annotation) if annotation is not None else ""
    defs = list(repo.iter_classes(name))
    if not defs:
        return None
    out = {name}
    for _, cls in defs:
        if not any(_py_name(b) == "Protocol" for b in cls.bases):
            continue
        wanted = {
            i.name
            for i in cls.body
            if isinstance(i, ast.FunctionDef | ast.AsyncFunctionDef) and not i.name.startswith("_")
        }
        for other in repo.class_defs:
            for _, c in repo.iter_classes(other):
                has = {
                    i.name for i in c.body if isinstance(i, ast.FunctionDef | ast.AsyncFunctionDef)
                }
                if wanted and wanted <= has:
                    out.add(other)
    return out


def _same_module(module: str, imported: str) -> bool:
    """Whether a repo module is the one an import names (`app.repo`, also from
    `src/app/repo.py`, or `repo` for `from .repo import x`)."""
    if not module or not imported:
        return False
    return module == imported or module.endswith("." + imported) or imported.endswith("." + module)


def _py_base_chain(repo: _PyRepo, start: str) -> list[str]:
    """Return `start` and its repo base classes in BFS declaration order."""
    order: list[str] = []
    seen: set[str] = {start}
    queue: list[str] = [start]
    while queue:
        cur = queue.pop(0)
        order.append(cur)
        for _, _, bases in repo.class_defs.get(cur, []):
            for base in bases:
                if base in repo.class_defs and base not in seen:
                    seen.add(base)
                    queue.append(base)
    return order


def _py_with_bases(repo: _PyRepo, names: set) -> set:
    """These repo classes and every repo class they inherit from, by name."""
    out: set[str] = set()
    for name in names:
        out.update(_py_base_chain(repo, name))
    return out


def _py_chain_lookup(repo: _PyRepo, node, models: frozenset = frozenset()) -> bool:
    """Whether a call is an ORM read or mutation on an owned repo model: a LOOKUPS call
    or a mutation/modifier chain (`update(M).where(...).values(...)`,
    `M.objects.filter(...).delete()`, `get_object_or_404(M, ...).delete()`,
    `db.get(M, id).delete()`, `select(M).where(...).limit(1)`) whose receiver chain has
    a filter/lookup head and names an owned model (or a parameter in `models`), or raw
    SQL SELECT on an owned table."""
    if not isinstance(node, ast.Call):
        return False
    outer = _py_name(node.func)
    owned = repo.models | models
    if outer not in LOOKUPS:
        if outer not in IDOR_CHAIN_TAILS:
            return False
        root, attrs = _chain_root_info(node)
        root_call = _py_name(root.func) if isinstance(root, ast.Call) else ""
        has_head = root_call in IDOR_FILTER_HEADS or any(a in IDOR_FILTER_HEADS for a in attrs)
        if not has_head:
            return False
        # Verify an owned model sits at the root (`M.objects...`) or in a query head
        # (`select(M)`, `update(M)`, `delete(M)`, `db.query(M)`, `get_object_or_404(M, ...)`,
        # `get_or_404(M, ...)`, `db.get(M, id)`), never inside arbitrary dict/cache args.
        if isinstance(root, ast.Name) and root.id in owned:
            return True
        if isinstance(root, ast.Call):
            if root_call in (
                "select",
                "update",
                "delete",
                "query",
                "get_object_or_404",
                "get_or_404",
            ):
                return any(isinstance(n, ast.Name) and n.id in owned for n in ast.walk(root))
            if root_call == "get" and root.args and isinstance(root.args[0], ast.Name):
                return root.args[0].id in owned
        cur: ast.AST | None = node
        while isinstance(cur, ast.Call):
            cname = _py_name(cur.func)
            if cur is not node:
                if cname in (
                    "select",
                    "update",
                    "delete",
                    "query",
                    "get_object_or_404",
                    "get_or_404",
                ):
                    if any(isinstance(n, ast.Name) and n.id in owned for n in ast.walk(cur)):
                        return True
                elif cname == "get" and cur.args and isinstance(cur.args[0], ast.Name):
                    if cur.args[0].id in owned:
                        return True
            cur = cur.func.value if isinstance(cur.func, ast.Attribute) else None
        return False
    if any(isinstance(n, ast.Name) and n.id in owned for n in ast.walk(node)):
        return True
    # Raw SQL: `conn.execute("SELECT ... FROM invoices ...", (i,))`, or the fetch on it,
    # on a table that names an owner column (_sql_owned_tables). SQL held in a variable
    # is not read.
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and _py_name(n.func) == "execute" and n.args:
            sql = _py_str(n.args[0])
            selected = stores._sql_select(sql)
            if selected is not None and selected[0] in repo.tables and not PUBLIC_ROWS.search(sql):
                return True
    return False


def _sql_owned_tables_in_tree(tree: ast.AST) -> set[str]:
    """Raw SQL tables in one AST whose CREATE TABLE, INSERT, or UPDATE names an owner column."""
    owned: set[str] = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
            continue
        text = node.value
        for m in CREATE_TABLE.finditer(text):
            end = stores._sql_group(text, m.end() - 1)
            if end is None:
                continue
            columns = [c.split()[0] for c in stores._sql_split(text[m.end() : end]) if c.split()]
            if any(OWNER_FIELD.match(stores._sql_name(c)) for c in columns):
                owned.add(stores._sql_name(m.group(1)))
        written = stores._sql_write(text)
        if written is not None and any(OWNER_FIELD.match(c) for c in written[1].values()):
            owned.add(written[0])
    return owned


def _is_principal_node(n, names: set) -> bool:
    """Whether AST node `n` reads one of `names` (including `g.*` and `current_user()`)."""
    if isinstance(n, ast.Name) and n.id in names:
        return True
    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
        if f"{n.value.id}.{n.attr}" in names:
            return True
        if n.value.id == "g" and "g.*" in names and G_USER.search(n.attr):
            return True
    # Flask-HTTPAuth's `auth.current_user()`, a login helper's `get_current_user()`
    if isinstance(n, ast.Call) and "current_user" in names:
        if _py_name(n.func) in ("current_user", "get_current_user"):
            return True
    return False


def _uses(node, names: set) -> bool:
    """Whether node reads one of names: a variable, a dotted name (`request.user`), or
    for "g.*" an attribute of flask.g named for a user."""
    return any(_is_principal_node(n, names) for n in ast.walk(node))


def _py_model(cls: ast.ClassDef):
    """(table name, has an owner field, foreign key targets, is_membership) for an ORM
    model: a class body declaring columns or fields (stores.yaml's shapes), or a
    SQLModel class with table=True, whose annotated names are its columns and whose
    table is its name in lower case. None for any other class."""
    sqlmodel = any(
        k.arg == "table" and isinstance(k.value, ast.Constant) and k.value.value is True
        for k in cls.keywords
    )
    model, owned = sqlmodel, False
    table, keys = (cls.name.lower() if sqlmodel else ""), set()
    col_names: list[str] = []
    for item in cls.body:
        if not isinstance(item, ast.Assign | ast.AnnAssign):
            continue
        target = item.targets[0] if isinstance(item, ast.Assign) else item.target
        value, ann = item.value, getattr(item, "annotation", None)
        if isinstance(target, ast.Name) and target.id == "__tablename__":
            table = _py_str(value) if value is not None else ""
            continue
        field_ = False
        if isinstance(value, ast.Call):
            name = _py_name(value.func)
            module = _py_name(value.func.value) if isinstance(value.func, ast.Attribute) else ""
            field_ = name in ("Column", "mapped_column") or (
                module == "models" and (name.endswith("Field") or name == "ForeignKey")
            )
            # ForeignKey("projects.id"), models.ForeignKey(Project): this record points at
            # its parent. A relationship() to children does not make it owned.
            for n in ast.walk(value):
                if isinstance(n, ast.Call) and _py_name(n.func) == "ForeignKey":
                    for a in n.args[:1]:
                        keys.add(_py_str(a).split(".")[0] if _py_str(a) else _py_name(a))
            # SQLModel: Field(foreign_key="user.id")
            for k in value.keywords:
                if k.arg == "foreign_key" and _py_str(k.value):
                    keys.add(_py_str(k.value).split(".")[0])
        if ann is not None:
            head = ann.value if isinstance(ann, ast.Subscript) else ann
            field_ = field_ or _py_name(head) == "Mapped" or sqlmodel
        model = model or field_
        if field_ and isinstance(target, ast.Name):
            col_names.append(target.id)
            if OWNER_FIELD.search(target.id):
                owned = True
    is_membership = (
        owned
        and bool(keys)
        and bool(MEMBERSHIP_MODEL.search(cls.name) or MEMBERSHIP_MODEL.search(table))
        and not any(c.lower() in PAYLOAD_COLUMN for c in col_names)
    )
    return (table, owned, keys, is_membership) if model else None


def _py_owned(info: dict) -> set:
    """The models a user owns: one with an owner field, one linked to users via a
    membership join table (e.g. SquadRoster(squad_id, account_id)), or one with a
    foreign key to an owned model (a task of a project its user owns). A record with no
    owner (a published article) is not another user's, so reading it by id is no IDOR."""
    owned = {name for name, (_, has_owner, _, _) in info.items() if has_owner}
    by_table: dict[str, set[str]] = {}
    for name, (table, _, _, _) in info.items():
        by_table.setdefault(name, set()).add(name)
        if table:
            by_table.setdefault(table, set()).add(name)
    for _, (_, _, keys, is_membership) in info.items():
        if not is_membership:
            continue
        for fk in keys:
            if not USER_TABLE.match(fk):
                owned |= by_table.get(fk, set())
    while True:
        names = owned | {info[n][0] for n in owned if info[n][0]}
        more = {n for n, (_, _, keys, _) in info.items() if n not in owned and keys & names}
        if not more:
            return owned
        owned |= more


def _py_follow(repo: _PyRepo, deps: list, depth: int, seen: set) -> tuple[bool, object]:
    """(gated, login): whether any of deps, or what they depend on, is a role gate (by
    its name, or by a check in its body), and the first login dependency among them."""
    login = None
    for d_rel, expr in deps:
        if not isinstance(expr, ast.Name | ast.Attribute | ast.Call):
            return True, None  # a lambda or the like: it may be a gate
        name = _py_name(expr)
        if name == "Security":
            return True, None  # Security(f, scopes=[...]) asks for a scope (_py_depends)
        # `allow = RoleChecker(["admin"])`: an instance runs its class's __call__.
        names = [name, *repo.instances.get(name, [])]
        if any(PRIV_CALL.search(n) for n in names):
            return True, None
        if name == "requires" and isinstance(expr, ast.Call) and expr.args:
            scope_arg = expr.args[0]
            scopes = (
                [_py_str(e) for e in scope_arg.elts]
                if isinstance(scope_arg, ast.List | ast.Tuple | ast.Set)
                else [_py_str(scope_arg)]
            )
            scopes = [s for s in scopes if s]
            if any(s.lower() != "authenticated" for s in scopes):
                return True, None  # e.g. @requires("admin") or ["authenticated", "admin"]
            if login is None and scopes:
                login = (d_rel, expr)
        elif login is None and PY_LOGIN.search(name):
            login = (d_rel, expr)
        if name in seen or depth >= MAX_HELPER_DEPTH:
            continue
        seen.add(name)
        # When several functions share the name, a gate in any of them counts.
        for f_rel, f_lineno, def_name in [loc for n in names for loc in repo.funcs.get(n, ())]:
            if _py_calls_gate_loc(repo, f_rel, f_lineno, 0, set()):
                return True, None
            f = repo.trees.node(f_rel, f_lineno, def_name, False)
            if f is None:
                continue
            gated, inner = _py_follow(repo, _py_param_deps(repo, f_rel, f), depth + 1, seen)
            if gated:
                return True, None
            login = login or inner
    return False, login


def _py_calls_gate_loc(
    repo: _PyRepo,
    rel: str,
    lineno: int,
    depth: int,
    seen: set,
    roles_only: bool = False,
) -> bool:
    """Walk precomputed gate summaries and callee names without re-parsing files."""
    key = (rel, lineno)
    if depth == 0 and not seen:
        cache_key = (rel, lineno, roles_only)
        cached = repo.calls_gate_cache.get(cache_key)
        if cached is not None:
            return cached
        res = _py_calls_gate_loc(repo, rel, lineno, 0, {"\0root"}, roles_only)
        repo.calls_gate_cache[cache_key] = res
        return res
    gate_pair = repo.func_gate.get(key)
    if gate_pair is None:
        return False
    if gate_pair[1 if roles_only else 0]:
        return True
    if depth >= MAX_HELPER_DEPTH:
        return False
    for cname in repo.func_callees.get(key, ()):
        if cname in seen:
            continue
        seen.add(cname)
        for f_rel, f_lineno, _ in repo.funcs.get(cname, ()):
            if _py_calls_gate_loc(repo, f_rel, f_lineno, depth + 1, seen, roles_only):
                return True
    return False


def _py_calls_gate(
    repo: _PyRepo, rel: str, fn, depth: int, seen: set, roles_only: bool = False
) -> bool:
    """A gate in a dependency's body or in a repo function it calls, found by name a few
    calls deep: litellm's user_api_key_auth checks the route against the caller's role
    in a helper. When several functions share a name, a gate in any of them counts.
    With roles_only, a check of ownership or object access is not a gate."""
    if (rel, fn.lineno) in repo.func_gate:
        return _py_calls_gate_loc(repo, rel, fn.lineno, depth, seen, roles_only)
    if _py_has_gate(repo, rel, fn, roles_only):
        return True
    if depth >= MAX_HELPER_DEPTH:
        return False
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and _py_name(node.func) not in seen:
            seen.add(_py_name(node.func))
            for f_rel, f in repo.iter_funcs(_py_name(node.func)):
                if _py_calls_gate(repo, f_rel, f, depth + 1, seen, roles_only):
                    return True
    return False


def _py_param_deps(repo: _PyRepo, rel: str, fn) -> list:
    """What a function's parameters depend on: `u = Depends(f)`, `Annotated[U, Depends(f)]`,
    or an alias of that (`u: CurrentUser`)."""
    out = []
    for arg, default in _py_params(fn):
        target = _py_depends(default) if default is not None else None
        if target is not None:
            out.append((rel, target))
        out += _py_annotation_deps(repo, rel, arg.annotation)
    return out


def _py_annotation_deps(repo: _PyRepo, rel: str, ann) -> list:
    if ann is None:
        return []
    if isinstance(ann, ast.Name | ast.Attribute) and _py_name(ann) in repo.aliases:
        return list(repo.aliases[_py_name(ann)])
    return [(rel, _py_depends(n)) for n in ast.walk(ann) if _py_depends(n) is not None]


def _py_dep_list(call) -> list:
    """The callables of a `dependencies=[Depends(f), ...]` keyword."""
    for k in call.keywords:
        if k.arg == "dependencies" and isinstance(k.value, ast.List | ast.Tuple):
            return [_py_depends(e) for e in k.value.elts if _py_depends(e) is not None]
    return []


def _py_depends(node):
    """f for `Depends(f)` or `Security(f, ...)`, else None. A Security() that names
    scopes is itself returned: the caller's token must hold them, so it is a gate."""
    if not (isinstance(node, ast.Call) and _py_name(node.func) in ("Depends", "Security")):
        return None
    scopes = next((k.value for k in node.keywords if k.arg == "scopes"), None)
    if _py_name(node.func) == "Security" and getattr(scopes, "elts", None):
        return node
    if node.args:
        return node.args[0]
    return next((k.value for k in node.keywords if k.arg == "dependency"), None)


def _py_has_gate(repo: _PyRepo, rel: str, fn, roles_only: bool = False) -> bool:
    """A predicate call named for a privilege (`require_role(u, "admin")`, `is_admin(u)`),
    or a test on a privilege field that denies (`if not u.is_superuser: raise`,
    `if u.role != "admin": abort(403)`, an assert). A call that acts on a role
    (`assign_role`) and a test that only logs are not one."""
    modules = {n for n, t in repo.imports.get(rel, {}).items() if n == t.rsplit(".", 1)[-1]}
    for node in ast.walk(fn):
        call = ROLE_CALL if roles_only else PRIV_CALL
        if isinstance(node, ast.Call) and call.search(_py_name(node.func)):
            if not PREDICATE & set(_words(_py_name(node.func))):
                continue
            # A zero-argument function of an imported module asks about the server.
            f = node.func
            package = isinstance(f, ast.Attribute) and _py_name(f.value) in modules
            if not (package and not node.args and not node.keywords):
                return True
        elif isinstance(node, ast.Assert) or (isinstance(node, ast.If) and _py_denies(node)):
            if _py_privilege_test(node.test, isinstance(node, ast.If), roles_only):
                return True
    return False


def _py_denies(node: ast.If) -> bool:
    """Whether an if's body ends the request: raise, return or abort()."""
    return any(
        isinstance(n, ast.Raise | ast.Return)
        or (isinstance(n, ast.Call) and _py_name(n.func).startswith("abort"))
        for stmt in node.body
        for n in ast.walk(stmt)
    )


def _words(name: str) -> list[str]:
    """`require_role` and `RequireRole` -> ["require", "role"]."""
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", name)]


def _py_privilege_test(test, negated: bool = False, roles_only: bool = False) -> bool:
    """A test on a privilege field. A comparison with None is a presence test, and one
    with a plain role (`role in {"user", "admin"}`) admits ordinary users."""
    field = ROLE_FIELD if roles_only else PRIV_FIELD
    compares = [n for n in ast.walk(test) if isinstance(n, ast.Compare)]
    for node in compares:
        sides = [node.left, *node.comparators]
        if not any(_py_mentions(s, True, roles_only) for s in sides):
            continue
        consts = [n.value for s in sides for n in ast.walk(s) if isinstance(n, ast.Constant)]
        non_bool = [c for c in consts if not isinstance(c, bool)]
        if None in non_bool:
            continue
        if not non_bool or (
            any(isinstance(c, str) and field.search(c) for c in non_bool)
            and all(field.search(c) for c in non_bool if isinstance(c, str))
        ):
            return True
    # Outside a comparison, any privilege field tested (`not user.is_superuser`).
    inside = {id(n) for c in compares for n in ast.walk(c)}
    if negated:
        return any(
            isinstance(n, ast.UnaryOp)
            and isinstance(n.op, ast.Not)
            and any(
                id(c) not in inside and _py_mentions(c, False, roles_only)
                for c in ast.walk(n.operand)
            )
            for n in ast.walk(test)
        )
    return any(id(n) not in inside and _py_mentions(n, False, roles_only) for n in ast.walk(test))


def _py_mentions(node, deep: bool = True, roles_only: bool = False) -> bool:
    field = ROLE_FIELD if roles_only else PRIV_FIELD
    return any(
        (isinstance(n, ast.Attribute) and field.search(n.attr))
        or (isinstance(n, ast.Name) and field.search(n.id))
        for n in (ast.walk(node) if deep else [node])
    )


def _py_reads_input(repo: _PyRepo, fn, kind: str, path: str) -> bool:
    """Whether the handler takes request input: a FastAPI parameter that is not a
    dependency, or Flask's request object or a path variable."""
    if kind in ("flask", "django"):
        if "<" in path:
            return True
        return _reads_attr(fn, "request", FLASK_INPUT if kind == "flask" else DJANGO_INPUT)
    if kind in ("fastapi", "starlette"):
        for arg, default in _py_params(fn):
            if arg.arg in ("self", "cls") or (default is not None and _py_depends(default)):
                continue
            ann = arg.annotation
            if ann is not None and any(_py_depends(n) is not None for n in ast.walk(ann)):
                continue
            name = _py_name(ann) if ann is not None else ""
            if name == "Request":
                if _reads_attr(fn, arg.arg, REQUEST_INPUT):
                    return True
                continue
            if name in NOT_INPUT or name in repo.aliases:
                continue
            return True
        return False
    return False


def _reads_attr(fn, var: str, attrs: frozenset) -> bool:
    """Whether fn reads one of attrs off the name var (`request.form`)."""
    return any(
        isinstance(n, ast.Attribute)
        and n.attr in attrs
        and isinstance(n.value, ast.Name)
        and n.value.id == var
        for n in ast.walk(fn)
    )


def _py_params(fn) -> list:
    """(parameter, default or None) for each parameter of a function."""
    args = fn.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    return [
        *zip(positional, defaults, strict=True),
        *zip(args.kwonlyargs, args.kw_defaults, strict=True),
    ]


def _py_name(node) -> str:
    """The last name of an expression: `f`, `a.f`, `f(...)`."""
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def _py_str(node) -> str:
    """A string literal's value; an f-string's literal parts with `{}` for each field."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    return ""


def _py_kwarg_str(call, *names: str) -> str:
    return next((_py_str(k.value) for k in call.keywords if k.arg in names), "")


TS_AUTHN_RULE = "ts-route-without-login"
TS_PRIV_RULE = "ts-privileged-route-login-only"
TS_UNSET_RULE = "ts-auth-skipped-when-secret-unset"
TS_MCP_HTTP_RULE = "ts-mcp-http-without-auth"
TS_AUTH_WORD = re.compile(
    r"(?i)auth|jwt|login|api_?key|credential|password|secret|signature"
    r"|permission|role|admin|verify|guard|protect|principal|identity"
    r"|current_?user|bearer|check_?access|has_?access|can_?access|token(?!count)"
)
TS_MCP_PATH = re.compile(r"(?i)/(?:mcp|sse|messages?)(?:/|$)")


def _ts_join_prefix(prefix: str, path: str) -> str:
    p = (prefix or "").rstrip("/")
    s = path if path.startswith("/") else f"/{path}"
    if not p or p == "/":
        return s
    return f"{p}{s}"


def _ts_prefix_matches(prefix: str | None, path: str) -> bool:
    if prefix is None or prefix in ("", "/", "*"):
        return True
    norm = prefix.rstrip("/")
    if norm.endswith("/*"):
        base = norm[:-2]
        return path == base or path.startswith(f"{base}/")
    return path == norm or path.startswith(f"{norm}/")


def scan_ts(root: Path, deadline: float | None = None) -> list[Finding]:
    """Syntax-based JS/TS authorization checks for Express, Hono, Fastify, and
    MCP HTTP servers (TS_AUTHN_RULE, TS_PRIV_RULE, TS_UNSET_RULE, TS_MCP_HTTP_RULE)."""
    if deadline is not None and time.monotonic() >= deadline:
        return []
    root = Path(root).resolve()
    files = [f for f in opengrep.sources(root, {"typescript", "javascript"}) if not unshipped(f)]
    if not files:
        return []
    try:
        facts_map = resolve_ts.authz_facts(root, files)
    except resolve_ts.ResolverError:
        return []

    by_file_name: dict[tuple[str, str], list[dict]] = {}
    for rel, facts in sorted(facts_map.items()):
        if not facts:
            continue
        for fn in facts.get("funcs", ()):
            by_file_name.setdefault((rel, fn["name"]), []).append(fn)

    def _mw_mentions_auth(cur_rel: str, name: str) -> bool:
        if TS_AUTH_WORD.search(name):
            return True
        return any(fn.get("mentions_auth") for fn in by_file_name.get((cur_rel, name), ()))

    def _mw_is_login(name: str) -> bool:
        return bool(PY_LOGIN.search(name) or PRIV_CALL.search(name))

    def _mw_is_priv(cur_rel: str, name: str) -> bool:
        if PRIV_CALL.search(name):
            return True
        return any(fn.get("has_priv_gate") for fn in by_file_name.get((cur_rel, name), ()))

    findings: list[Finding] = []
    for rel, facts in sorted(facts_map.items()):
        if deadline is not None and time.monotonic() >= deadline:
            break
        if not facts:
            continue
        uses = sorted(facts.get("uses", ()), key=lambda u: u["line"])
        routes = facts.get("routes", ())

        # Map child router -> [use entries]
        mounts: dict[str, list[dict]] = {}
        global_auth_apps: set[str] = set()
        for u in uses:
            if u.get("mounted"):
                mounts.setdefault(u["mounted"], []).append(u)
            if (u.get("prefix") is None or u.get("prefix") in ("", "/", "*")) and not u.get(
                "mounted"
            ):
                if u.get("has_auth_inline") or any(
                    _mw_mentions_auth(rel, m) for m in u.get("mw_names", ())
                ):
                    global_auth_apps.add(u["target"])

        def _resolve_root(
            rname: str,
            route_line: int,
            route_path: str,
            _uses=uses,
            _mounts=mounts,
            _seen: frozenset[str] = frozenset(),
        ) -> list[tuple[str, str, list[str], bool, bool]]:
            if rname in _seen:
                return []
            seen = _seen | {rname}
            local_mw: list[str] = []
            local_auth = False
            local_priv = False
            for u in _uses:
                if u["target"] != rname or u.get("mounted") or u["line"] >= route_line:
                    continue
                if _ts_prefix_matches(u.get("prefix"), route_path):
                    local_mw.extend(u.get("mw_names", ()))
                    if u.get("has_auth_inline"):
                        local_auth = True
                    if u.get("has_priv_inline"):
                        local_priv = True
            parent_mounts = _mounts.get(rname, ())
            if not parent_mounts:
                return [(rname, route_path, local_mw, local_auth, local_priv)]
            out: list[tuple[str, str, list[str], bool, bool]] = []
            for m in parent_mounts:
                full_path = _ts_join_prefix(m.get("prefix") or "", route_path)
                p_mw = [*m.get("mw_names", ()), *local_mw]
                p_auth = local_auth or bool(m.get("has_auth_inline"))
                p_priv = local_priv or bool(m.get("has_priv_inline"))
                for root_app, rpath, r_mw, r_auth, r_priv in _resolve_root(
                    m["target"], m["line"], full_path, _seen=seen
                ):
                    out.append(
                        (
                            root_app,
                            rpath,
                            [*r_mw, *p_mw],
                            r_auth or p_auth,
                            r_priv or p_priv,
                        )
                    )
            return out

        by_app: dict[str, list[tuple[str, dict, str, list[str], bool, bool]]] = {}
        app_route_auth: dict[str, list[tuple[str, bool, bool]]] = {}
        for rt in routes:
            for root_app, full_path, inherited_mw, inh_auth, inh_priv in _resolve_root(
                rt["target"], rt["line"], rt["path"]
            ):
                chain_mw = [*inherited_mw, *rt.get("mw_names", ())]
                by_app.setdefault(root_app, []).append(
                    (rt["method"], rt, full_path, chain_mw, inh_auth, inh_priv)
                )

        for app_name, app_routes in sorted(by_app.items()):
            if deadline is not None and time.monotonic() >= deadline:
                break
            login_count = 0
            open_routes: list[tuple[str, dict, str]] = []
            for method, rt, full_path, chain_mw, inh_auth, inh_priv in app_routes:
                h_name = rt.get("handler_name")
                h_funcs = by_file_name.get((rel, h_name), ()) if h_name else ()
                h_mentions_auth = bool(rt.get("handler_mentions_auth")) or any(
                    fn.get("mentions_auth") for fn in h_funcs
                )
                h_priv_gate = (
                    inh_priv
                    or bool(rt.get("handler_has_priv_gate"))
                    or any(fn.get("has_priv_gate") for fn in h_funcs)
                    or any(_mw_is_priv(rel, m) for m in chain_mw)
                )
                h_reads_input = bool(rt.get("handler_reads_input")) or (
                    bool(h_name) and any(fn.get("reads_input") for fn in h_funcs)
                )
                has_login = any(_mw_is_login(m) for m in chain_mw)
                has_any_auth = (
                    inh_auth
                    or h_mentions_auth
                    or has_login
                    or any(_mw_mentions_auth(rel, m) for m in chain_mw)
                )
                segments = [
                    s.lstrip("_").lower() for s in full_path.split("/") if s and s[0] not in ":*{"
                ]
                is_public = (
                    method in ("OPTIONS", "HEAD")
                    or not segments
                    or any(PUBLIC_SEGMENT.match(s) for s in segments)
                    or (method == "GET" and any(PUBLIC_READ_SEGMENT.match(s) for s in segments))
                )
                app_route_auth.setdefault(app_name, []).append((full_path, has_any_auth, is_public))
                is_admin = any(s.startswith(("admin", "internal")) for s in segments) or bool(
                    MARK_COMMENT.search(rt.get("comment") or "")
                )
                if is_admin and has_login and not h_priv_gate and h_reads_input:
                    findings.append(
                        Finding(
                            rule=TS_PRIV_RULE,
                            cwe="CWE-862",
                            base_severity=Severity.medium,
                            evidence_tier=EvidenceTier.pattern_only,
                            source_kind=SourceKind.http_input,
                            flow=[
                                FlowStep(
                                    file=rel,
                                    line=rt["line"],
                                    snippet=rt["snippet"],
                                    kind=StepKind.source,
                                    note=f"{method} {full_path} has login middleware only",
                                ),
                                FlowStep(
                                    file=rel,
                                    line=rt["handler_line"],
                                    snippet=rt["handler_snippet"],
                                    kind=StepKind.sink,
                                    note="no role or privilege check found in route chain or handler",
                                ),
                            ],
                            message=(
                                f"{method} {full_path} looks privileged but checks login only. "
                                "Add a role or permission check before acting on the request."
                            ),
                        )
                    )
                if is_public:
                    continue
                if has_login or h_priv_gate:
                    login_count += 1
                elif not has_any_auth:
                    open_routes.append((method, rt, full_path))

            if login_count >= 2 and login_count >= len(open_routes):
                for method, rt, full_path in open_routes:
                    findings.append(
                        Finding(
                            rule=TS_AUTHN_RULE,
                            cwe="CWE-306",
                            base_severity=Severity.medium,
                            evidence_tier=EvidenceTier.pattern_only,
                            source_kind=SourceKind.http_input,
                            flow=[
                                FlowStep(
                                    file=rel,
                                    line=rt["handler_line"],
                                    snippet=rt["handler_snippet"],
                                    kind=StepKind.source,
                                    note="handler takes requests with no login middleware or check",
                                ),
                                FlowStep(
                                    file=rel,
                                    line=rt["line"],
                                    snippet=rt["snippet"],
                                    kind=StepKind.sink,
                                    note=f"{method} {full_path} requires no login",
                                ),
                            ],
                            message=(
                                f"{method} {full_path} requires no login, while {login_count} "
                                "other routes of this app do. Add the authentication middleware "
                                "the other routes use if it is not meant to be public."
                            ),
                        )
                    )

        for gate in facts.get("unset_gates", ()):
            findings.append(
                Finding(
                    rule=TS_UNSET_RULE,
                    cwe="CWE-306",
                    base_severity=Severity.medium,
                    evidence_tier=EvidenceTier.pattern_only,
                    source_kind=SourceKind.http_input,
                    flow=[
                        FlowStep(
                            file=rel,
                            line=gate["func_line"],
                            snippet=gate["func_snippet"],
                            kind=StepKind.source,
                            note="auth check",
                        ),
                        FlowStep(
                            file=rel,
                            line=gate["if_line"],
                            snippet=gate["if_snippet"],
                            kind=StepKind.sink,
                            note=f"{gate['secret_name']} defaults to empty and skips auth when unset",
                        ),
                    ],
                    message=(
                        f"Auth check skips verification when {gate['secret_name']} is unset or "
                        "empty. Refuse requests or fail startup when the secret is not configured."
                    ),
                )
            )

        for listen in facts.get("mcp_listens", ()):
            target = listen.get("target") or ""
            if target in global_auth_apps:
                continue
            t_routes = app_route_auth.get(target, ())
            mcp_routes = [r for r in t_routes if TS_MCP_PATH.search(r[0])]
            if mcp_routes and all(r[1] for r in mcp_routes):
                continue
            if not mcp_routes:
                non_public = [r for r in t_routes if not r[2]]
                if non_public and all(r[1] for r in non_public):
                    continue
            findings.append(
                Finding(
                    rule=TS_MCP_HTTP_RULE,
                    cwe="CWE-306",
                    base_severity=Severity.medium,
                    evidence_tier=EvidenceTier.pattern_only,
                    source_kind=SourceKind.http_input,
                    flow=[
                        FlowStep(
                            file=rel,
                            line=listen["line"],
                            snippet=listen["snippet"],
                            kind=StepKind.sink,
                            note=f"MCP HTTP server binds {listen['host']} with no auth check found",
                        )
                    ],
                    message=(
                        f"This MCP HTTP server binds to non-loopback host {listen['host']} with "
                        "no authentication middleware or check found. Require authentication or "
                        "bind to 127.0.0.1."
                    ),
                )
            )
    return findings
