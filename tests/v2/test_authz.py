"""The opt-in authorization check (rowan2.authz) on Go gin route tables.

Each test writes a small gin app: a router, a login middleware and handlers. A route
line marked `// expect` must be reported; every other route must not be.
"""

import re
from pathlib import Path

import pytest

from rowan2 import authz, opengrep, resolve_go
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import EvidenceTier, Severity

# Denies superusers and checks a licence: neither is a role gate (ragflow's shape).
LOGIN_ONLY = """
if user.IsSuperuser != nil && *user.IsSuperuser {
    c.AbortWithStatus(http.StatusForbidden)
    return
}
if !license.IsAdminAvailable() {
    c.AbortWithStatus(http.StatusServiceUnavailable)
    return
}
"""
# The same middleware name, but it lets only superusers through.
ADMIN_GATE = """
if !*user.IsSuperuser {
    c.AbortWithStatus(http.StatusForbidden)
    return
}
"""

HANDLERS = """package app

import (
    "net/http"
    "os"

    "github.com/gin-gonic/gin"
)

type Handler struct{ svc *Service }

type Service struct{}

func (s *Service) Set(id string) {}

func (s *Service) CheckPermission(uid string, perm string) bool { return false }

type fileReq struct {
    Path string `json:"path"`
}

func (h *Handler) SetRuntime(c *gin.Context) {
    h.svc.Set(c.Param("tenant_id"))
    c.JSON(http.StatusOK, nil)
}

func (h *Handler) ImportFile(c *gin.Context) {
    var req fileReq
    if err := c.ShouldBindJSON(&req); err != nil {
        return
    }
    data, _ := os.ReadFile(req.Path)
    c.JSON(http.StatusOK, data)
}

func (h *Handler) Purge(c *gin.Context) {
    h.svc.Set("all")
    c.JSON(http.StatusOK, nil)
}

func (h *Handler) Checked(c *gin.Context) {
    if !h.svc.CheckPermission(c.GetString("user_id"), "admin") {
        c.AbortWithStatus(http.StatusForbidden)
        return
    }
    h.svc.Set(c.Param("id"))
}

func RequireAdmin() gin.HandlerFunc {
    return func(c *gin.Context) {
        if c.GetString("role") != "admin" {
            c.AbortWithStatus(http.StatusForbidden)
        }
    }
}
"""

MIDDLEWARE = """package app

import (
    "net/http"

    "example.com/app/license"
    "github.com/gin-gonic/gin"
)

type User struct {
    ID          string
    IsSuperuser *bool
}

type AuthHandler struct{}

func lookup(token string) (*User, error) { return nil, nil }

func (a *AuthHandler) AuthMiddleware() gin.HandlerFunc {
    return func(c *gin.Context) {
        user, err := lookup(c.GetHeader("Authorization"))
        if err != nil {
            c.AbortWithStatus(http.StatusUnauthorized)
            return
        }
        %s
        c.Set("user_id", user.ID)
        c.Next()
    }
}
"""

ROUTER = """package app

import "github.com/gin-gonic/gin"

type Router struct {
    auth *AuthHandler
    h    *Handler
}

func (r *Router) Setup(engine *gin.Engine) {
    authorized := engine.Group("")
    authorized.Use(r.auth.AuthMiddleware())
    {
        v1 := authorized.Group("/api/v1")
        admin := v1.Group("/admin")
%s
    }
}
"""

EXPECT = re.compile(r"//.*\bexpect\b")


def _app(tmp_path: Path, routes: str, middleware: str = LOGIN_ONLY, extra: str = "") -> Path:
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n")
    (tmp_path / "license").mkdir()
    (tmp_path / "license" / "license.go").write_text(
        "package license\n\nfunc IsAdminAvailable() bool { return true }\n"
    )
    (tmp_path / "handlers.go").write_text(HANDLERS)
    (tmp_path / "middleware.go").write_text(MIDDLEWARE % middleware)
    (tmp_path / "router.go").write_text(ROUTER % routes)
    if extra:
        (tmp_path / "extra.go").write_text(extra)
    return tmp_path


def _expected(root: Path) -> set[tuple[str, int]]:
    marks = set()
    for f in sorted(root.rglob("*.go")):
        for n, line in enumerate(f.read_text().splitlines(), 1):
            if EXPECT.search(line):
                marks.add((f.relative_to(root).as_posix(), n))
    return marks


def _found(root: Path) -> set[tuple[str, int]]:
    edges, _ = resolve_go.resolve_calls(root, cache=False)
    return {(f.sink.file, f.sink.line) for f in authz.scan_go(root, edges)}


def test_admin_path_with_login_only_is_reported(tmp_path):
    root = _app(tmp_path, '        admin.POST("/runtime/:tenant_id", r.h.SetRuntime) // expect')
    assert _found(root) == _expected(root) == {("router.go", 16)}


def test_finding_shape(tmp_path):
    root = _app(tmp_path, '        admin.POST("/runtime/:tenant_id", r.h.SetRuntime)')
    edges, _ = resolve_go.resolve_calls(root, cache=False)
    [f] = authz.scan_go(root, edges)
    assert f.rule == "go-gin-privileged-route-login-only"
    assert f.cwe == "CWE-862"
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.severity == Severity.medium
    assert "/api/v1/admin/runtime/:tenant_id" in f.message
    assert [(s.file, s.line) for s in f.flow] == [
        ("router.go", 12),
        ("handlers.go", 22),
        ("router.go", 16),
    ]


def test_internal_comment_marks_a_route(tmp_path):
    root = _app(
        tmp_path,
        '        v1.POST("/tenant/import", r.h.ImportFile) // Internal API only expect\n'
        '        v1.POST("/tenant/other", r.h.ImportFile)',
    )
    assert _found(root) == _expected(root)


def test_route_registered_through_a_helper(tmp_path):
    extra = """package app

import "github.com/gin-gonic/gin"

func RegisterAdmin(g *gin.RouterGroup, h *Handler) {
    g.POST("/runtime/:tenant_id", h.SetRuntime) // expect
}
"""
    root = _app(tmp_path, "        RegisterAdmin(admin, r.h)", extra=extra)
    assert _found(root) == _expected(root) == {("extra.go", 6)}


def test_middleware_that_admits_only_superusers_is_a_gate(tmp_path):
    root = _app(tmp_path, '        admin.POST("/runtime/:tenant_id", r.h.SetRuntime)', ADMIN_GATE)
    assert _found(root) == set()


def test_handler_with_permission_check_is_not_reported(tmp_path):
    root = _app(tmp_path, '        admin.POST("/item/:id", r.h.Checked)')
    assert _found(root) == set()


def test_route_level_and_group_level_gates(tmp_path):
    root = _app(
        tmp_path,
        '        admin.POST("/a/:tenant_id", RequireAdmin(), r.h.SetRuntime)\n'
        '        gated := v1.Group("/internal", RequireAdmin())\n'
        '        gated.POST("/b/:tenant_id", r.h.SetRuntime)',
    )
    assert _found(root) == set()


def test_unmarked_route_is_not_reported(tmp_path):
    root = _app(tmp_path, '        v1.POST("/docs/:tenant_id", r.h.SetRuntime)')
    assert _found(root) == set()


def test_handler_without_request_input_is_not_reported(tmp_path):
    root = _app(tmp_path, '        admin.POST("/purge", r.h.Purge)')
    assert _found(root) == set()


def test_route_with_no_login_middleware_is_not_reported(tmp_path):
    # No middleware at all: the route may be served on an internal listener.
    root = _app(
        tmp_path,
        '        open := engine.Group("/internal")\n'
        '        open.POST("/x/:tenant_id", r.h.SetRuntime)',
    )
    assert _found(root) == set()


def test_middleware_added_after_a_group_is_made_does_not_reach_it(tmp_path):
    # gin copies the parent's handlers when Group() is called.
    routes = (
        '        early := engine.Group("/admin")\n'
        "        engine.Use(r.auth.AuthMiddleware())\n"
        '        early.POST("/x/:tenant_id", r.h.SetRuntime)'
    )
    root = _app(tmp_path, routes)
    assert _found(root) == set()


def test_a_route_table_reached_with_a_gate_anywhere_is_not_reported(tmp_path):
    # Setup is walked on its own (engine parameter, login only) and from Main, which
    # gives the engine an admin gate first: the route is reported only if both agree.
    extra = """package app

import "github.com/gin-gonic/gin"

func Main(r *Router) {
    e := gin.New()
    e.Use(RequireAdmin())
    r.Setup(e)
}
"""
    root = _app(tmp_path, '        admin.POST("/runtime/:tenant_id", r.h.SetRuntime)', extra=extra)
    assert _found(root) == set()


def test_a_test_router_does_not_count(tmp_path):
    # The test registers the route with no login middleware; that is not what ships.
    helper = """package app

import "github.com/gin-gonic/gin"

func RegisterAdmin(g *gin.RouterGroup, h *Handler) {
    g.POST("/runtime/:tenant_id", h.SetRuntime) // expect
}
"""
    test = """package app

import "github.com/gin-gonic/gin"

func TestRoutes(h *Handler) {
    e := gin.New()
    g := e.Group("/admin")
    RegisterAdmin(g, h)
}
"""
    root = _app(tmp_path, "        RegisterAdmin(admin, r.h)", extra=helper)
    (root / "extra_test.go").write_text(test)
    assert _found(root) == _expected(root) == {("extra.go", 6)}


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_reports_the_rule_only_with_the_flag(tmp_path):
    root = _app(tmp_path, '        admin.POST("/runtime/:tenant_id", r.h.SetRuntime)')
    rules = load_rules()
    assert authz.RULE not in {f.rule for f in scan(root, rules).findings}
    found = [f for f in scan(root, rules, authz=True).findings if f.rule == authz.RULE]
    assert [(f.sink.file, f.sink.line) for f in found] == [("router.go", 16)]


def test_line_table_counts_rows_as_tree_sitter_does(tmp_path):
    # tree-sitter ends a row at \n only; str.splitlines also splits at a form feed or
    # vertical tab, which would shift every later line and read the wrong one.
    routes = (
        "        // a note\x0cwith a form feed\n"
        '        v1.POST("/tenant/import", r.h.ImportFile) // Internal API only'
    )
    root = _app(tmp_path, routes)
    (root / "handlers.go").write_text("// header\x0bwith a vertical tab\n" + HANDLERS)
    edges, _ = resolve_go.resolve_calls(root, cache=False)
    [f] = authz.scan_go(root, edges)
    for step in f.flow:
        rows = (root / step.file).read_text().split("\n")
        assert step.snippet == rows[step.line - 1].strip()


# ---------------------------------------------------------------------------
# Python: FastAPI and Flask
# ---------------------------------------------------------------------------

# get_current_user turns away pending accounts by role (open-webui's shape): that is
# a login check, not a role gate, since ordinary users pass it.
PY_DEPS = """from typing import Annotated

from fastapi import Depends, HTTPException


class User:
    id: str
    role: str
    is_superuser: bool


def get_current_user(token: str = "") -> User:
    user = lookup(token)
    if user.role not in {"user", "admin"}:
        raise HTTPException(401)
    return user


def get_admin_user(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403)
    return user


def check_owner(user: User = Depends(get_current_user)) -> User:
    if not user.is_superuser:
        raise HTTPException(403)
    return user


def get_db():
    yield None


CurrentUser = Annotated[User, Depends(get_current_user)]
"""

PY_ROUTER = """from fastapi import APIRouter, Depends

from app.deps import CurrentUser, User, check_owner, get_admin_user, get_current_user, get_db

router = APIRouter(prefix="/admin"%s)

%s
"""

PY_MAIN = """from fastapi import FastAPI

from app.routers import admin

app = FastAPI()
app.include_router(admin.router, prefix="/api/v1"%s)
"""

EXPECT_PY = re.compile(r"#.*\bexpect\b")


def _py_app(tmp_path: Path, routes: str, router_kw: str = "", include_kw: str = "") -> Path:
    (tmp_path / "app" / "routers").mkdir(parents=True)
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "routers" / "__init__.py").write_text("")
    (tmp_path / "app" / "deps.py").write_text(PY_DEPS)
    (tmp_path / "app" / "routers" / "admin.py").write_text(PY_ROUTER % (router_kw, routes))
    (tmp_path / "app" / "main.py").write_text(PY_MAIN % include_kw)
    return tmp_path


def _py_expected(root: Path) -> set[tuple[str, int]]:
    marks = set()
    for f in sorted(root.rglob("*.py")):
        for n, line in enumerate(f.read_text().splitlines(), 1):
            if EXPECT_PY.search(line):
                marks.add((f.relative_to(root).as_posix(), n))
    return marks


def _py_found(root: Path) -> set[tuple[str, int]]:
    return {(f.sink.file, f.sink.line) for f in authz.scan_py(root)}


LOGIN_ROUTE = """@router.post("/users/{user_id}/role")  # expect
def set_role(user_id: str, role: str, user: User = Depends(get_current_user)):
    return {"id": user_id, "role": role}
"""


def test_py_admin_route_with_login_only_is_reported(tmp_path):
    root = _py_app(tmp_path, LOGIN_ROUTE)
    assert _py_found(root) == _py_expected(root) == {("app/routers/admin.py", 7)}


def test_py_finding_shape(tmp_path):
    root = _py_app(tmp_path, LOGIN_ROUTE)
    [f] = authz.scan_py(root)
    assert f.rule == "py-privileged-route-login-only"
    assert f.cwe == "CWE-862"
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.severity == Severity.medium
    assert "/api/v1/admin/users/{user_id}/role" in f.message
    assert [(s.file, s.line) for s in f.flow] == [
        ("app/routers/admin.py", 8),
        ("app/routers/admin.py", 8),
        ("app/routers/admin.py", 7),
    ]


def test_py_annotated_alias_and_router_level_login(tmp_path):
    routes = """@router.get("/audit")  # expect
def audit(q: str, user: CurrentUser):
    return q


@router.delete("/cache/{key}")  # expect
def drop(key: str):
    return key
"""
    root = _py_app(tmp_path, routes, router_kw=", dependencies=[Depends(get_current_user)]")
    assert _py_found(root) == _py_expected(root)


def test_py_comment_marks_a_route(tmp_path):
    root = _py_app(tmp_path, "")
    other = """from fastapi import APIRouter

from app.deps import CurrentUser

router = APIRouter()


@router.post("/reindex")  # Internal API only expect
def reindex(collection: str, user: CurrentUser):
    return collection


@router.post("/search")
def search(q: str, user: CurrentUser):
    return q
"""
    (root / "app" / "routers" / "tools.py").write_text(other)
    assert _py_found(root) == _py_expected(root) == {("app/routers/tools.py", 8)}


def test_py_role_gate_in_route_dependency(tmp_path):
    routes = """@router.post("/users/{user_id}/role")
def set_role(user_id: str, user: User = Depends(get_admin_user)):
    return user_id


@router.post("/users/{user_id}/flag", dependencies=[Depends(get_admin_user)])
def flag(user_id: str, user: CurrentUser):
    return user_id


@router.post("/users/{user_id}/owner")
def owner(user_id: str, user: User = Depends(check_owner)):
    return user_id
"""
    root = _py_app(tmp_path, routes)
    assert _py_found(root) == set()


def test_py_role_gate_on_the_router(tmp_path):
    root = _py_app(tmp_path, LOGIN_ROUTE, router_kw=", dependencies=[Depends(get_admin_user)]")
    assert _py_found(root) == set()


def test_py_role_gate_on_include_router(tmp_path):
    root = _py_app(tmp_path, LOGIN_ROUTE, include_kw=", dependencies=[Depends(get_admin_user)]")
    assert _py_found(root) == set()


def test_py_role_gate_in_handler_body(tmp_path):
    routes = """@router.post("/users/{user_id}/role")
def set_role(user_id: str, user: User = Depends(get_current_user)):
    if not user.is_superuser:
        raise PermissionError()
    return user_id


@router.post("/users/{user_id}/other")
def other(user_id: str, user: CurrentUser):
    if user.role != "admin":
        raise PermissionError()
    return user_id
"""
    root = _py_app(tmp_path, routes)
    assert _py_found(root) == set()


def test_py_role_gate_in_a_helper_the_dependency_calls(tmp_path):
    # litellm's shape: the key check looks the route up against the caller's role in
    # a helper, so an unlisted route is admin-only.
    routes = """def _check_route(route, role):
    if route not in ALLOWED and role != "admin":
        raise PermissionError()


def user_api_key_auth(request: Request):
    _check_route(request.url.path, lookup(request))


@router.patch("/users/{user_id}/role", dependencies=[Depends(user_api_key_auth)])
def set_role(user_id: str):
    return user_id
"""
    root = _py_app(tmp_path, routes)
    assert _py_found(root) == set()


def test_py_route_with_no_login_is_not_reported(tmp_path):
    routes = """@router.post("/users/{user_id}/role")
def set_role(user_id: str, db=Depends(get_db)):
    return user_id
"""
    root = _py_app(tmp_path, routes)
    assert _py_found(root) == set()


def test_py_unmarked_route_is_not_reported(tmp_path):
    root = _py_app(tmp_path, LOGIN_ROUTE.replace("  # expect", ""))
    (root / "app" / "routers" / "admin.py").write_text(
        (root / "app" / "routers" / "admin.py").read_text().replace('"/admin"', '"/users"')
    )
    assert _py_found(root) == set()


def test_py_handler_without_request_input_is_not_reported(tmp_path):
    routes = """@router.post("/purge")
def purge(user: User = Depends(get_current_user)):
    return None
"""
    root = _py_app(tmp_path, routes)
    assert _py_found(root) == set()


def test_py_test_files_do_not_count(tmp_path):
    root = _py_app(tmp_path, "")
    (root / "app" / "routers" / "test_admin.py").write_text(PY_ROUTER % ("", LOGIN_ROUTE))
    assert _py_found(root) == set()


FLASK_APP = """from flask import Blueprint, request
from flask_login import login_required

from app.auth import admin_required

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/users/<int:uid>", methods=["POST"])  # expect
@login_required
def set_role(uid):
    return request.form["role"]


@bp.route("/settings", methods=["POST"])
@login_required
@admin_required
def settings():
    return request.form["x"]


@bp.route("/ping")
def ping():
    return request.args["x"]
"""


def test_py_flask_login_required_admin_route(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "views.py").write_text(FLASK_APP)
    assert _py_found(tmp_path) == _py_expected(tmp_path) == {("app/views.py", 9)}


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_reports_the_py_rule_only_with_the_flag(tmp_path):
    root = _py_app(tmp_path, LOGIN_ROUTE)
    rules = load_rules()
    assert authz.PY_RULE not in {f.rule for f in scan(root, rules).findings}
    found = [f for f in scan(root, rules, authz=True).findings if f.rule == authz.PY_RULE]
    assert [(f.sink.file, f.sink.line) for f in found] == [("app/routers/admin.py", 7)]


def _one_file(tmp_path: Path, source: str) -> Path:
    (tmp_path / "app.py").write_text(source)
    return tmp_path


APP_HEAD = """from fastapi import Depends, FastAPI, HTTPException, Security

app = FastAPI()


def get_current_user(): ...


"""


def test_py_deeply_nested_file_is_skipped(tmp_path):
    root = _one_file(tmp_path, "x = " + "+".join(["1"] * 200_000) + "\n")
    (root / "nest.py").write_text(
        "def f():\n"
        + "".join("    " * (i + 1) + "if x:\n" for i in range(150))
        + "    " * 151
        + "pass\n"
    )
    assert _py_found(root) == set()


def test_py_security_scopes_are_a_gate(tmp_path):
    root = _one_file(
        tmp_path,
        APP_HEAD + '@app.post("/admin/users")\n'
        'def f(name: str, user=Security(get_current_user, scopes=["admin"])): ...\n',
    )
    assert _py_found(root) == set()


ROLE_CHECKER = """class RoleChecker:
    def __init__(self, roles):
        self.roles = roles

    def __call__(self, user=Depends(get_current_user)):
        if user.kind not in self.roles:
            raise HTTPException(403)


"""


def test_py_callable_instance_dependency_is_followed(tmp_path):
    root = _one_file(
        tmp_path,
        APP_HEAD + ROLE_CHECKER + 'allow = RoleChecker(["admin"])\n\n\n'
        '@app.post("/admin/users", dependencies=[Depends(allow)])\n'
        "def f(name: str, user=Depends(get_current_user)): ...\n",
    )
    assert _py_found(root) == set()
    other = (root / "app.py").read_text().replace("RoleChecker", "Checker")
    (root / "app.py").write_text(other.replace("Depends(allow)", 'Depends(Checker(["admin"]))'))
    assert _py_found(root) == set()


@pytest.mark.parametrize(
    "body",
    [
        # Not a deny: the privilege test only logs or notifies.
        "    item = db.get(iid)\n    if item.owner_id != user.id:\n        log('x')\n",
        '    if body.role == "admin":\n        notify()\n',
        # Assigning a role is what the endpoint does, not a check on the caller.
        "    crud.assign_role(iid, role)\n",
    ],
)
def test_py_privilege_mention_that_does_not_deny_is_not_a_gate(tmp_path, body):
    source = (
        APP_HEAD + '@app.post("/admin/items/{iid}")  # expect\n'
        "def f(iid: int, role: str, body: dict, user=Depends(get_current_user)):\n" + body
    )
    root = _one_file(tmp_path, source)
    assert _py_found(root) == _py_expected(root) == {("app.py", 9)}


def test_py_login_that_checks_a_role_is_present_is_not_a_gate(tmp_path):
    source = APP_HEAD.replace(
        "def get_current_user(): ...",
        "def get_current_user(token: str):\n"
        "    payload = decode(token)\n"
        "    if payload.role is None:\n"
        "        raise HTTPException(401)\n"
        "    return payload",
    )
    source += '@app.post("/admin/users")  # expect\ndef f(name: str, user=Depends(get_current_user)): ...\n'
    root = _one_file(tmp_path, source)
    assert _py_found(root) == _py_expected(root)


def test_py_api_route_methods_not_literal(tmp_path):
    root = _one_file(
        tmp_path,
        APP_HEAD + '@app.api_route("/admin/x", methods=METHODS)\n'
        "def f(name: str, user=Depends(get_current_user)): ...\n",
    )
    [f] = authz.scan_py(root)
    assert f.message.startswith("ANY /admin/x")


def test_engine_helper_called_from_main_with_login_only_is_reported(tmp_path):
    extra = """package app

import "github.com/gin-gonic/gin"

func RegisterAdminEngine(e *gin.Engine, h *Handler) {
    e.POST("/admin/runtime/:tenant_id", h.SetRuntime) // expect
}

func Main(r *Router) {
    e := gin.New()
    e.Use(r.auth.AuthMiddleware())
    RegisterAdminEngine(e, r.h)
}
"""
    root = _app(tmp_path, "", extra=extra)
    assert _found(root) == _expected(root) == {("extra.go", 6)}


def test_py_denying_superusers_or_empty_roles_is_not_a_gate(tmp_path):
    routes = """@router.post("/users/{user_id}/role")  # expect
def deny_super(user_id: str, user: User = Depends(get_current_user)):
    if user.is_superuser:
        raise PermissionError()
    return user_id


@router.post("/users/{user_id}/other")  # expect
def empty_roles(user_id: str, user: User = Depends(get_current_user)):
    if len(user.role) == 0:
        raise PermissionError()
    return user_id
"""
    root = _py_app(tmp_path, routes)
    assert _py_found(root) == _py_expected(root)
