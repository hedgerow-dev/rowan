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
def test_scan_reports_the_rule_by_default_and_not_when_off(tmp_path):
    root = _app(tmp_path, '        admin.POST("/runtime/:tenant_id", r.h.SetRuntime)')
    rules = load_rules()
    assert authz.RULE not in {f.rule for f in scan(root, rules, authz=False).findings}
    found = [f for f in scan(root, rules).findings if f.rule == authz.RULE]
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
def test_scan_reports_the_py_rule_by_default_and_not_when_off(tmp_path):
    root = _py_app(tmp_path, LOGIN_ROUTE)
    rules = load_rules()
    assert authz.PY_RULE not in {f.rule for f in scan(root, rules, authz=False).findings}
    found = [f for f in scan(root, rules).findings if f.rule == authz.PY_RULE]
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


# IDOR (docs/v2/idor.md): a route with a login reads or changes a record by a request id
# and never scopes the lookup by the caller. `# expect` marks the lookup reported.
IDOR_MODELS = """from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Note(Base):
    __tablename__ = "notes"
    id = Column(Integer, primary_key=True)
    owner_id = Column(String)
    body = Column(String)
"""

IDOR_DEPS = """from fastapi import Depends, HTTPException

from app.models import Note


class User:
    id: str
    role: str
    is_active: bool


def get_current_user(token: str = "") -> User:
    return lookup(token)


def get_db():
    yield None


def get_owned_note(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):
    note = db.query(Note).filter_by(id=note_id, owner_id=user.id).first()
    if note is None:
        raise HTTPException(404)
    return note


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403)
    return user
"""

IDOR_REPO = """from fastapi import HTTPException

from app.models import Note


def fetch(db, note_id):
    return db.get(Note, note_id)  # expect


def fetch_checked(db, note_id, user):
    note = db.get(Note, note_id)
    if note.owner_id != user.id:
        raise HTTPException(403)
    return note
"""

IDOR_ROUTES = """from fastapi import APIRouter, Depends, HTTPException

from app import repo
from app.deps import User, get_current_user, get_db, get_owned_note, require_admin
from app.models import Note

router = APIRouter(prefix="/notes")


@router.get("/{note_id}")
def read_note(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):
    return db.get(Note, note_id)  # expect


@router.get("/via-repo/{note_id}")
def read_via_repo(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):
    return repo.fetch(db, note_id)


@router.delete("/{note_id}")
def delete_note(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):
    note = db.get(Note, note_id)  # expect
    db.delete(note)


@router.get("/active/{note_id}")
def read_if_active(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):
    if not user.is_active:
        raise HTTPException(403)
    return db.get(Note, note_id)  # expect


@router.get("/query")
def read_by_query(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):
    return db.query(Note).filter_by(id=note_id).first()  # expect


@router.get("/mine/{note_id}")
def read_filtered(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):
    return db.query(Note).filter_by(id=note_id, owner_id=user.id).first()


@router.get("/checked/{note_id}")
def read_checked(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):
    note = db.get(Note, note_id)
    if note.owner_id != user.id:
        raise HTTPException(403)
    return note


@router.get("/checked-in-repo/{note_id}")
def read_checked_in_repo(
    note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)
):
    return repo.fetch_checked(db, note_id, user)


@router.get("/owned/{note_id}")
def read_owned(note: Note = Depends(get_owned_note)):
    return note


@router.get("/admin/{note_id}")
def read_any(note_id: int, db=Depends(get_db), admin: User = Depends(require_admin)):
    return db.get(Note, note_id)


@router.get("/public/{note_id}")
def read_public(note_id: int, db=Depends(get_db)):
    return db.get(Note, note_id)


@router.get("/me")
def read_mine(db=Depends(get_db), user: User = Depends(get_current_user)):
    return db.query(Note).filter_by(owner_id=user.id).all()
"""


def _idor_app(tmp_path: Path, routes: str = IDOR_ROUTES) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "models.py").write_text(IDOR_MODELS)
    (tmp_path / "app" / "deps.py").write_text(IDOR_DEPS)
    (tmp_path / "app" / "repo.py").write_text(IDOR_REPO)
    (tmp_path / "app" / "routes.py").write_text(routes)
    return tmp_path


def _idor_found(root: Path) -> set[tuple[str, int]]:
    return {(f.sink.file, f.sink.line) for f in authz.scan_py(root) if f.rule == authz.IDOR_RULE}


def test_idor_lookups_the_caller_never_scopes_are_reported(tmp_path):
    root = _idor_app(tmp_path)
    assert _idor_found(root) == _py_expected(root)


def test_idor_finding_shape(tmp_path):
    root = _idor_app(tmp_path)
    [f] = [
        f
        for f in authz.scan_py(root)
        if f.rule == authz.IDOR_RULE and f.sink.file == "app/routes.py" and f.sink.line == 12
    ]
    assert f.cwe == "CWE-639"
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.severity == Severity.medium
    assert "GET /notes/{note_id}" in f.message
    assert f.flow[0].file == "app/routes.py" and f.flow[0].line == 11  # the request id
    assert "owner-check-not-found" in {a.kind for a in f.assumptions}


# The same app on raw SQL (sqlite3, psycopg): a table is owned when its CREATE TABLE or an
# INSERT into it names an owner column, and a SELECT from it is the record lookup.
SQL_STORE = """import sqlite3
from dataclasses import dataclass
from typing import Protocol

SCHEMA = '''
CREATE TABLE IF NOT EXISTS invoices (id INTEGER PRIMARY KEY, owner_id INTEGER, total INTEGER);
CREATE TABLE IF NOT EXISTS articles (id INTEGER PRIMARY KEY, title TEXT);
CREATE TABLE IF NOT EXISTS archive (id INTEGER PRIMARY KEY, owner_id INTEGER);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, user_id INTEGER, line TEXT);
CREATE TABLE IF NOT EXISTS receipts (id INTEGER PRIMARY KEY, account_id INTEGER);
CREATE TABLE IF NOT EXISTS ledger (id INTEGER PRIMARY KEY, owner_id INTEGER);
'''


@dataclass
class Invoice:
    id: int
    owner_id: int
    total: int


def get_store():
    yield InvoiceStore(sqlite3.connect("app.db"))


class Invoices(Protocol):
    def find(self, invoice_id: int): ...

    def find_for(self, invoice_id: int, owner_id: int): ...

    def article(self, article_id: int): ...


class ArchiveStore:
    # its own `find`, which no route reaches: a call to Invoices.find is not this one
    def __init__(self, conn):
        self.conn = conn

    def find(self, entry_id: int):
        return self.conn.execute("SELECT * FROM archive WHERE id = ?", (entry_id,)).fetchone()

    def get(self, entry_id: int):
        return self.conn.execute("SELECT * FROM archive WHERE id = ?", (entry_id,)).fetchone()


class BaseStore:
    table_name = "ledger"

    def __init__(self, conn):
        self.conn = conn

    def get(self, entry_id: int):
        return self.conn.execute("SELECT * FROM ledger WHERE id = ?", (entry_id,)).fetchone()  # expect


class LedgerStore(BaseStore):
    pass


def get(conn, invoice_id: int):
    # shares its name with requests.get, which a route calls: not this one
    return conn.execute("SELECT * FROM invoices WHERE owner_id = 0 AND id = ?", (invoice_id,))


class AuditLog:
    def __init__(self, conn):
        self.conn = conn

    def entry(self, entry_id: int):
        return self.conn.execute("SELECT * FROM audit WHERE id = ?", (entry_id,)).fetchone()  # expect


class InvoiceStore:
    def __init__(self, conn):
        self.conn = conn

    def find(self, invoice_id: int):
        row = self.conn.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()  # expect
        return Invoice(**dict(row)) if row else None

    def find_for(self, invoice_id: int, owner_id: int):
        sql = "SELECT * FROM invoices WHERE id = ? AND owner_id = ?"
        return self.conn.execute(sql, (invoice_id, owner_id)).fetchone()

    def article(self, article_id: int):
        return self.conn.execute("SELECT * FROM articles WHERE id = ?", (article_id,)).fetchone()

    def published(self, invoice_id: int):
        return self.conn.execute(
            "SELECT * FROM invoices WHERE id = ? AND status = 'published'", (invoice_id,)
        ).fetchone()


class ReceiptStore:
    def __init__(self, conn):
        self.conn = conn

    def find(self, receipt_id: int):
        return self.conn.execute("SELECT * FROM receipts WHERE id = ?", (receipt_id,)).fetchone()  # expect
"""

# Another router's helper by the same name, which only a name match would reach.
SQL_OTHER_ROUTES = """from app.store import ArchiveStore


def _found(store: ArchiveStore, invoice_id: int):
    return store.find(invoice_id)
"""

SQL_ROUTES = """from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from requests import get

from app.deps import User, get_current_user
from app.store import AuditLog, Invoices, LedgerStore, ReceiptStore, get_store

LogDep = Annotated[AuditLog, Depends(get_store)]

router = APIRouter(prefix="/invoices")


def _found(store: Invoices, invoice_id: int):
    invoice = store.find(invoice_id)
    if invoice is None:
        raise HTTPException(404)
    return invoice


@router.get("/{invoice_id}")
def read_invoice(
    invoice_id: int, user: User = Depends(get_current_user), store=Depends(get_store)
):
    return _found(store, invoice_id)


@router.get("/checked/{invoice_id}")
def read_checked(
    invoice_id: int, user: User = Depends(get_current_user), store=Depends(get_store)
):
    invoice = _found(store, invoice_id)
    if invoice.owner_id != user.id:
        raise HTTPException(404)
    return invoice


@router.get("/mine/{invoice_id}")
def read_mine(invoice_id: int, user: User = Depends(get_current_user), store=Depends(get_store)):
    return store.find_for(invoice_id, user.id)


@router.get("/articles/{article_id}")
def read_article(
    article_id: int, user: User = Depends(get_current_user), store=Depends(get_store)
):
    return store.article(article_id)


@router.get("/audit/{entry_id}")
def read_audit(entry_id: int, log: LogDep, user=Depends(get_current_user)):
    return log.entry(entry_id)


@router.get("/published/{invoice_id}")
def read_published(
    invoice_id: int, user: User = Depends(get_current_user), store=Depends(get_store)
):
    return store.published(invoice_id)


@router.get("/ledger/{entry_id}")
def read_ledger(entry_id: int, ledger: LedgerStore = Depends(get_store), user=Depends(get_current_user)):
    return ledger.get(entry_id)


@router.get("/remote/{invoice_id}")
def read_remote(invoice_id: int, user: User = Depends(get_current_user)):
    return get(f"https://billing.example/{invoice_id}")


@router.get("/receipts/local/{receipt_id}")
def read_receipt_local(
    receipt_id: int, user: User = Depends(get_current_user), conn=Depends(get_store)
):
    receipts = ReceiptStore(conn)
    return receipts.find(receipt_id)


@router.get("/receipts/{receipt_id}")
def read_receipt(receipt_id: int, user: User = Depends(get_current_user), conn=Depends(get_store)):
    return ReceiptStore(conn).find(receipt_id)
"""


def test_idor_raw_sql_lookups_of_owned_tables(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "deps.py").write_text(IDOR_DEPS)
    (tmp_path / "app" / "models.py").write_text(IDOR_MODELS)
    (tmp_path / "app" / "store.py").write_text(SQL_STORE)
    (tmp_path / "app" / "routes.py").write_text(SQL_ROUTES)
    (tmp_path / "app" / "other_routes.py").write_text(SQL_OTHER_ROUTES)
    assert _idor_found(tmp_path) == _py_expected(tmp_path)


FLASK_IDOR = """from flask import Blueprint, abort
from flask_login import current_user, login_required

from app.models import Note

bp = Blueprint("notes", __name__)


@bp.route("/notes/<int:note_id>")
@login_required
def show(note_id):
    return Note.query.get_or_404(note_id).body  # expect


@bp.route("/mine/<int:note_id>")
@login_required
def show_mine(note_id):
    note = Note.query.get_or_404(note_id)
    if note.owner_id != current_user.id:
        abort(403)
    return note.body
"""


def test_idor_flask_login_required_view(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(IDOR_REPO.replace("  # expect", ""))  # not called
    (root / "app" / "views.py").write_text(FLASK_IDOR)
    assert _idor_found(root) == _py_expected(root) == {("app/views.py", 12)}


IDOR_BRANCH_ONLY = """from fastapi import APIRouter, Depends, HTTPException

from app.deps import User, get_current_user, get_db
from app.models import Note

router = APIRouter()


@router.get("/notes/{note_id}")
def read_note(
    note_id: int, fmt: str = "json", db=Depends(get_db), user: User = Depends(get_current_user)
):
    note = db.get(Note, note_id)  # expect
    if fmt == "pdf" and note.owner_id != user.id:
        raise HTTPException(403)
    return note
"""


def test_idor_check_only_in_a_non_default_branch(tmp_path):
    root = _idor_app(tmp_path, routes=IDOR_BRANCH_ONLY)
    assert ("app/routes.py", 13) in _idor_found(root)


def test_idor_check_inside_a_while_loop_is_not_always_run(tmp_path):
    # Issue #107: a while loop enclosing the check crashed the pass (While has no .iter).
    routes = IDOR_BRANCH_ONLY.replace(
        '    if fmt == "pdf" and note.owner_id != user.id:\n        raise HTTPException(403)\n',
        "    while fmt:\n        if note.owner_id != user.id:\n            raise HTTPException(403)\n"
        "        fmt = fmt[1:]\n",
    )
    assert routes != IDOR_BRANCH_ONLY
    root = _idor_app(tmp_path, routes=routes)
    assert ("app/routes.py", 13) in _idor_found(root)


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_reports_idor_by_default_and_not_when_off(tmp_path):
    root = _idor_app(tmp_path)
    rules = load_rules()
    assert authz.IDOR_RULE not in {f.rule for f in scan(root, rules, authz=False).findings}
    found = {f.rule for f in scan(root, rules).findings}
    assert authz.IDOR_RULE in found


# Flask with its own login decorator and the caller in flask.g, and the other ways a
# caller check is written: an else branch that denies, a check helper, a parent record
# the caller owns.
FLASK_G_IDOR = """from flask import Blueprint, abort, g

from app.auth import require_auth
from app.models import Note

bp = Blueprint("g_notes", __name__)


def ensure_owner(note, user_id):
    if note.owner_id != user_id:
        abort(403)


@bp.route("/g/<int:note_id>")
@require_auth
def show(note_id):
    return Note.query.get(note_id)  # expect


@bp.route("/g/inverted/<int:note_id>")
@require_auth
def show_inverted(note_id):
    note = Note.query.get(note_id)
    if note.owner_id == g.user_id:
        pass
    else:
        abort(403)
    return note


@bp.route("/g/helper/<int:note_id>")
@require_auth
def show_helper(note_id):
    note = Note.query.get(note_id)
    ensure_owner(note, g.user_id)
    return note


@bp.route("/g/logged/<int:note_id>")
@require_auth
def show_logged(note_id):
    note = Note.query.get(note_id)  # expect
    print(note, g.user_id)
    return note


@bp.route("/g/parent/<int:folder_id>/<int:note_id>")
@require_auth
def show_in_folder(folder_id, note_id):
    folder = Note.query.filter_by(id=folder_id, owner_id=g.user_id).first()
    return Note.query.filter_by(id=note_id, parent_id=folder.id).first()
"""


def test_idor_flask_g_principal_and_other_check_shapes(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(IDOR_REPO.replace("  # expect", ""))
    (root / "app" / "views.py").write_text(FLASK_G_IDOR)
    assert _idor_found(root) == _py_expected(root) == {("app/views.py", 17), ("app/views.py", 42)}


def test_idor_a_record_with_no_owner_is_not_reported(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(IDOR_REPO.replace("  # expect", ""))
    (root / "app" / "models.py").write_text(
        IDOR_MODELS + "\n\nclass Article(Base):\n"
        "    __tablename__ = 'articles'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    status = Column(String)\n"
    )
    (root / "app" / "views.py").write_text(
        "from flask import Blueprint\n"
        "from flask_login import login_required\n\n"
        "from app.models import Article\n\n"
        "bp = Blueprint('articles', __name__)\n\n\n"
        "@bp.route('/articles/<int:article_id>')\n"
        "@login_required\n"
        "def show(article_id):\n"
        "    return Article.query.get(article_id)\n"
    )
    assert _idor_found(root) == set()


def test_idor_through_a_generic_get_by_id_helper(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(
        "from app.models import Note\n\n\n"
        "def _by_id(db, model, record_id):\n"
        "    return db.get(model, record_id)\n\n\n"
        "def fetch(db, note_id):\n"
        "    return _by_id(db, Note, note_id)  # expect\n\n\n"
        "def fetch_mine(db, note_id, user_id):\n"
        "    note = _by_id(db, Note, note_id)\n"
        "    if note.owner_id != user_id:\n"
        "        return None\n"
        "    return note\n"
    )
    (root / "app" / "routes.py").write_text(
        "from fastapi import APIRouter, Depends\n\n"
        "from app import repo\n"
        "from app.deps import User, get_current_user, get_db\n\n"
        "router = APIRouter()\n\n\n"
        '@router.get("/a/{note_id}")\n'
        "def a(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    return repo.fetch(db, note_id)\n\n\n"
        '@router.get("/b/{note_id}")\n'
        "def b(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    return repo.fetch_mine(db, note_id, user.id)\n"
    )
    assert _idor_found(root) == _py_expected(root) == {("app/repo.py", 9)}


# Route discovery: a blueprint made in one module and used in another (microblog's
# app/main), Flask-RESTX namespace resources (CTFd), and Flask-RESTful resources added
# with add_resource or a wrapper of it, with a login in an inherited `decorators` list
# (redash's BaseResource).
def test_idor_blueprint_imported_from_another_module(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(IDOR_REPO.replace("  # expect", ""))
    (root / "app" / "main").mkdir()
    (root / "app" / "main" / "__init__.py").write_text(
        "from flask import Blueprint\n\nbp = Blueprint('main', __name__)\n"
    )
    (root / "app" / "main" / "routes.py").write_text(
        "from flask_login import login_required\n\n"
        "from app.main import bp\n"
        "from app.models import Note\n\n\n"
        "@bp.route('/notes/<int:note_id>')\n"
        "@login_required\n"
        "def show(note_id):\n"
        "    return Note.query.get(note_id)  # expect\n"
    )
    assert _idor_found(root) == _py_expected(root) == {("app/main/routes.py", 10)}


RESOURCES = """from flask_login import current_user, login_required
from flask_restful import Api, Resource
from flask_restx import Namespace

from app.models import Note

ns = Namespace("notes", path="/x")
api = Api()


class BaseResource(Resource):
    decorators = [login_required]


@ns.route("/<int:note_id>")
class NoteX(Resource):
    method_decorators = [login_required]

    def get(self, note_id):
        return Note.query.get(note_id)  # expect

    def delete(self, note_id):
        note = Note.query.get(note_id)
        if note.owner_id != current_user.id:
            return {}, 403
        return note


class NoteRest(BaseResource):
    def get(self, note_id):
        return Note.query.get(note_id)  # expect


class PublicNote(Resource):
    def get(self, note_id):
        return Note.query.get(note_id)


class Wrapper:
    def add_org_resource(self, resource, *urls):
        return api.add_resource(resource, *urls)


org = Wrapper()
api.add_resource(NoteRest, "/rest/<int:note_id>")
org.add_org_resource(PublicNote, "/public/<int:note_id>")
"""


def test_idor_flask_restx_and_restful_resources(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(IDOR_REPO.replace("  # expect", ""))
    (root / "app" / "api.py").write_text(RESOURCES)
    assert _idor_found(root) == _py_expected(root) == {("app/api.py", 20), ("app/api.py", 31)}


def test_resource_routes_are_listed(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "api.py").write_text(RESOURCES)
    got = {(m, p) for _, _, _, m, p in authz.py_routes(root)}
    assert {("GET", "/x/<int:note_id>"), ("DELETE", "/x/<int:note_id>")} <= got
    assert {("GET", "/rest/<int:note_id>"), ("GET", "/public/<int:note_id>")} <= got


def test_idor_users_table_and_id_checks_are_not_reported(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(IDOR_REPO.replace("  # expect", ""))
    (root / "app" / "models.py").write_text(
        IDOR_MODELS + "\n\nclass Account(Base):\n"
        "    __tablename__ = 'accounts'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    username = Column(String)\n"
        "    notes = relationship('Note')\n"
    )
    (root / "app" / "views.py").write_text(
        "from flask import Blueprint, abort\n"
        "from flask_httpauth import HTTPTokenAuth\n\n"
        "from app.models import Account, Note\n\n"
        "bp = Blueprint('accounts', __name__)\n"
        "token_auth = HTTPTokenAuth()\n\n\n"
        "@bp.route('/accounts/<int:id>')\n"
        "@token_auth.login_required\n"
        "def profile(id):\n"
        "    return Account.query.get(id)\n\n\n"
        "@bp.route('/notes/<int:id>', methods=['PUT'])\n"
        "@token_auth.login_required\n"
        "def update(id):\n"
        "    if token_auth.current_user().id != id:\n"
        "        abort(403)\n"
        "    return Note.query.filter_by(owner_id=id).all()\n"
    )
    assert _idor_found(root) == set()


SQLMODEL_MODELS = """import uuid

from sqlmodel import Field, SQLModel


class ItemBase(SQLModel):
    title: str


class Item(ItemBase, table=True):
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    owner_id: uuid.UUID = Field(foreign_key="user.id")


class Tag(SQLModel, table=True):
    id: int = Field(primary_key=True)
    item_id: uuid.UUID = Field(foreign_key="item.id")


class Banner(SQLModel, table=True):
    id: int = Field(primary_key=True)
    text: str


class ItemPublic(ItemBase):
    owner_id: uuid.UUID
"""


def test_idor_sqlmodel_tables(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(IDOR_REPO.replace("  # expect", ""))
    (root / "app" / "models.py").write_text(SQLMODEL_MODELS)
    (root / "app" / "routes.py").write_text(
        "import uuid\n\n"
        "from fastapi import APIRouter, Depends\n\n"
        "from app.deps import User, get_current_user, get_db\n"
        "from app.models import Banner, Item, ItemPublic, Tag\n\n"
        "router = APIRouter()\n\n\n"
        '@router.get("/items/{id}")\n'
        "def item(id: uuid.UUID, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    return db.get(Item, id)  # expect\n\n\n"
        '@router.get("/tags/{id}")\n'
        "def tag(id: int, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    return db.get(Tag, id)  # expect\n\n\n"
        '@router.get("/banners/{id}")\n'
        "def banner(id: int, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    return db.get(Banner, id)\n\n\n"
        '@router.get("/public/{id}")\n'
        "def public(id: int, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    return db.get(ItemPublic, id)\n"
    )
    assert _idor_found(root) == _py_expected(root)


def test_idor_a_check_returned_as_a_flag(tmp_path):
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(
        "from app.models import Note\n\n\n"
        "def fetch_checked(db, note_id, user_id):\n"
        "    note = db.get(Note, note_id)\n"
        "    allowed = note is not None and note.owner_id == user_id\n"
        "    return note, allowed\n"
    )
    (root / "app" / "routes.py").write_text(
        "from fastapi import APIRouter, Depends, HTTPException\n\n"
        "from app import repo\n"
        "from app.deps import User, get_current_user, get_db\n"
        "from app.models import Note\n\n"
        "router = APIRouter()\n\n\n"
        '@router.get("/a/{note_id}")\n'
        "def a(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    note, allowed = repo.fetch_checked(db, note_id, user.id)\n"
        "    if not allowed:\n"
        "        raise HTTPException(403)\n"
        "    return note\n\n\n"
        '@router.get("/b/{note_id}")\n'
        "def b(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    note, allowed = repo.fetch_checked(db, note_id, user.id)\n"
        "    return note\n\n\n"
        '@router.get("/c/{note_id}")\n'
        "def c(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    note = db.get(Note, note_id)\n"
        "    mine = note.owner_id == user.id\n"
        "    if not mine:\n"
        "        raise HTTPException(403)\n"
        "    return note\n"
    )
    # b ignores the flag: the lookup in the repo function is reported through it.
    found = {
        (f.flow[0].line, f.sink.file, f.sink.line)
        for f in authz.scan_py(root)
        if f.rule == authz.IDOR_RULE
    }
    assert found == {(19, "app/repo.py", 5)}


DJANGO_MODELS = """from django.conf import settings
from django.db import models


class Note(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    body = models.TextField()
"""

DJANGO_VIEWS = """from django.contrib.auth.decorators import login_required, permission_required
from django.shortcuts import get_object_or_404

from notes.models import Note


@login_required
def show(request, pk):
    return get_object_or_404(Note, pk=pk)  # expect


@login_required
def show_mine(request, pk):
    return get_object_or_404(Note, pk=pk, owner=request.user)


@login_required
def show_related(request, pk):
    return request.user.note_set.get(pk=pk)


@login_required
def edit(request, note_id):
    note = Note.objects.get(id=note_id)  # expect
    note.body = request.POST["body"]
    note.save()


@permission_required("notes.view_any")
def show_any(request, pk):
    return Note.objects.get(pk=pk)


def public(request, pk):
    return Note.objects.get(pk=pk)


def not_routed(request, pk):
    return Note.objects.get(pk=pk)
"""

DJANGO_URLS = """from django.urls import path, re_path

from notes import views

urlpatterns = [
    path("notes/<int:pk>/", views.show),
    path("mine/<int:pk>/", views.show_mine),
    path("related/<int:pk>/", views.show_related),
    re_path(r"^edit/(?P<note_id>[0-9]+)/$", views.edit),
    path("any/<int:pk>/", views.show_any),
    path("public/<int:pk>/", views.public),
]
"""


def _django_app(tmp_path: Path, views: str = DJANGO_VIEWS, urls: str = DJANGO_URLS) -> Path:
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes" / "__init__.py").write_text("")
    (tmp_path / "notes" / "models.py").write_text(DJANGO_MODELS)
    (tmp_path / "notes" / "views.py").write_text(views)
    (tmp_path / "notes" / "urls.py").write_text(urls)
    return tmp_path


def test_idor_django_function_views(tmp_path):
    root = _django_app(tmp_path)
    assert _idor_found(root) == _py_expected(root)
    got = {(m, p) for _, _, kind, m, p in authz.py_routes(root) if kind == "django"}
    assert ("ANY", "notes/<int:pk>/") in got and ("ANY", "^edit/(?P<note_id>[0-9]+)/$") in got


DJANGO_CLASS_VIEWS = """from django.contrib.auth.mixins import LoginRequiredMixin
from django.views.generic import DetailView, ListView, UpdateView
from rest_framework import permissions, viewsets

from notes.models import Note


class NoteDetail(LoginRequiredMixin, DetailView):
    model = Note  # expect


class NoteEdit(LoginRequiredMixin, UpdateView):
    model = Note

    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)


class NoteList(LoginRequiredMixin, ListView):
    model = Note


class PublicDetail(DetailView):
    model = Note


class IsOwner(permissions.BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.owner == request.user


class NoteViewSet(viewsets.ModelViewSet):
    queryset = Note.objects.all()  # expect
    permission_classes = [permissions.IsAuthenticated]


class OwnedViewSet(viewsets.ModelViewSet):
    queryset = Note.objects.all()
    permission_classes = [permissions.IsAuthenticated, IsOwner]


class ScopedViewSet(viewsets.ModelViewSet):
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)


class DefaultViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = Note.objects.all()  # expect


class DottedViewSet(viewsets.ModelViewSet):
    queryset = Note.objects.all()  # expect
    permission_classes = [rest_framework.permissions.IsAuthenticated]
"""

DRF_SETTINGS = """REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}
"""


def test_idor_django_class_views_and_drf_viewsets(tmp_path):
    root = _django_app(tmp_path, views=DJANGO_CLASS_VIEWS, urls="")
    (root / "notes" / "settings.py").write_text(DRF_SETTINGS)
    assert _idor_found(root) == _py_expected(root)


def test_idor_drf_viewset_without_a_known_login_is_not_reported(tmp_path):
    root = _django_app(tmp_path, views=DJANGO_CLASS_VIEWS, urls="")
    assert ("notes/views.py", 50) not in _idor_found(root)  # DefaultViewSet


DJANGO_HELPER_VIEWS = """from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest
from django.shortcuts import get_object_or_404

from notes.models import Member, Note, Project


def _project_for(request, code):
    return get_object_or_404(Project, code=code, owner=request.user)


def _project_and_role(request, code):
    return _project_for(request, code), "rw"


@login_required
def ping(request, code, n):
    project, _rw = _project_and_role(request, code)
    return get_object_or_404(Note, project=project, n=n)


@login_required
def switch(request, code, note_code):
    project = _project_for(request, code)
    note = get_object_or_404(Note, code=note_code)
    if note.project_id != project.id:
        return HttpResponseBadRequest()
    return note


@login_required
def team(request, code):
    project = get_object_or_404(Project, code=code)
    if request.user.is_superuser:
        return project
    get_object_or_404(Member, project=project, user=request.user)
    return project


@login_required
def leak(request, code):
    return get_object_or_404(Project, code=code)  # expect
"""

DJANGO_HELPER_MODELS = (
    DJANGO_MODELS
    + """

class Project(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    code = models.UUIDField()


class Member(models.Model):
    project = models.ForeignKey(Project, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
"""
)


def test_idor_django_request_helpers_and_membership_lookups(tmp_path):
    urls = (
        "from django.urls import path\n\nfrom notes import views\n\n"
        "urlpatterns = [\n"
        '    path("p/<uuid:code>/<int:n>/", views.ping),\n'
        '    path("s/<uuid:code>/<uuid:note_code>/", views.switch),\n'
        '    path("t/<uuid:code>/", views.team),\n'
        '    path("l/<uuid:code>/", views.leak),\n'
        "]\n"
    )
    root = _django_app(tmp_path, views=DJANGO_HELPER_VIEWS, urls=urls)
    (root / "notes" / "models.py").write_text(DJANGO_HELPER_MODELS)
    assert _idor_found(root) == _py_expected(root) == {("notes/views.py", 42)}


def test_idor_a_presence_check_is_not_an_owner_check(tmp_path):
    # The helper is given the caller's id but does not use it to scope the lookup.
    root = _idor_app(tmp_path, routes="")
    (root / "app" / "repo.py").write_text(
        "from app.models import Note\n\n\n"
        "def fetch(db, note_id, user_id):\n"
        "    return db.get(Note, note_id)  # expect\n"
    )
    (root / "app" / "routes.py").write_text(
        "from fastapi import APIRouter, Depends, HTTPException\n\n"
        "from app import repo\n"
        "from app.deps import User, get_current_user, get_db\n\n"
        "router = APIRouter()\n\n\n"
        '@router.get("/n/{note_id}")\n'
        "def n(note_id: int, db=Depends(get_db), user: User = Depends(get_current_user)):\n"
        "    note = repo.fetch(db, note_id, user.id)\n"
        "    if note is None:\n"
        "        raise HTTPException(404)\n"
        "    return note\n"
    )
    assert _idor_found(root) == _py_expected(root) == {("app/repo.py", 5)}


def test_flask_registration_prefix_replaces_the_blueprints_own(tmp_path):
    """Flask (checked on 3.1): register_blueprint(bp, url_prefix=X) replaces bp's url_prefix;
    FastAPI's include_router(prefix=) is prepended to the router's."""
    (tmp_path / "app.py").write_text(
        "from flask import Flask, Blueprint\n"
        "from fastapi import FastAPI, APIRouter\n"
        "bp = Blueprint('s', __name__, url_prefix='/search')\n"
        "kept = Blueprint('k', __name__, url_prefix='/kept')\n"
        "@bp.post('/ask')\n"
        "def ask(): return 'ok'\n"
        "@kept.get('/x')\n"
        "def x(): return 'ok'\n"
        "app = Flask(__name__)\n"
        "app.register_blueprint(bp, url_prefix='/v2')\n"
        "app.register_blueprint(kept)\n"
        "router = APIRouter(prefix='/items')\n"
        "@router.get('/run')\n"
        "def run(): return 'ok'\n"
        "api = FastAPI()\n"
        "api.include_router(router, prefix='/api')\n"
    )
    got = {(m, p) for _, _, _, m, p in authz.py_routes(tmp_path)}
    assert {("POST", "/v2/ask"), ("GET", "/kept/x"), ("GET", "/api/items/run")} <= got


def test_a_router_reexported_by_a_package_keeps_its_mount_prefixes(tmp_path):
    """`from pkg.api.v1 import validate_router`, where pkg/api/v1/__init__.py only re-exports
    `from pkg.api.v1.validate import router as validate_router`: the mount still counts."""
    files = {
        "src/pkg/__init__.py": "",
        "src/pkg/api/__init__.py": "from pkg.api.router import router\n",
        "src/pkg/api/v1/__init__.py": "from pkg.api.v1.validate import router as validate_router\n",
        "src/pkg/api/v1/validate.py": (
            "from fastapi import APIRouter\n"
            "router = APIRouter(prefix='/validate')\n"
            "@router.post('/code')\n"
            "def code(): return 'ok'\n"
        ),
        "src/pkg/api/router.py": (
            "from fastapi import APIRouter\n"
            "from pkg.api.v1 import validate_router\n"
            "router = APIRouter(prefix='/api/v1')\n"
            "router.include_router(validate_router)\n"
        ),
        "src/pkg/main.py": (
            "from fastapi import FastAPI\n"
            "from pkg.api import router\n"
            "app = FastAPI()\n"
            "app.include_router(router)\n"
        ),
    }
    for name, src in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(src)
    got = {(m, p) for _, _, _, m, p in authz.py_routes(tmp_path)}
    assert got == {("POST", "/api/v1/validate/code")}


def test_a_router_returned_by_a_factory_function_gets_its_include_prefix(tmp_path):
    """`app.include_router(get_items_router(), prefix=...)`, where the function builds the
    router and returns it: the routes get the prefix, also an empty path (the root)."""
    files = {
        "pkg/__init__.py": "",
        "pkg/routers/__init__.py": "from pkg.routers.items import get_items_router\n",
        "pkg/routers/items.py": (
            "from fastapi import APIRouter\n"
            "def get_items_router() -> APIRouter:\n"
            "    router = APIRouter()\n"
            "    @router.post('')\n"
            "    def create(name: str): return name\n"
            "    @router.get('/{item_id}')\n"
            "    def read(item_id: str): return item_id\n"
            "    return router\n"
        ),
        "pkg/main.py": (
            "from fastapi import FastAPI\n"
            "from pkg.routers import get_items_router\n"
            "from .routers.items import get_items_router as items_again\n"
            "app = FastAPI()\n"
            "app.include_router(get_items_router(), prefix='/api/v1/items')\n"
            "app.include_router(items_again(), prefix='/v2/items')\n"
        ),
    }
    for name, src in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(src)
    got = {(m, p) for _, _, _, m, p in authz.py_routes(tmp_path)}
    assert got == {
        ("POST", "/api/v1/items"),
        ("GET", "/api/v1/items/{item_id}"),
        ("POST", "/v2/items"),
        ("GET", "/v2/items/{item_id}"),
    }


def test_restx_namespace_paths_and_add_namespace_mounts(tmp_path):
    """Flask-RESTX (checked on 1.3): a Namespace serves at `/<name>` unless given path=,
    add_namespace(ns, path=X) replaces that, and the Api's prefix= goes in front."""
    files = {
        "ns_files.py": (
            "from flask_restx import Namespace, Resource\n"
            "ns = Namespace('files', description='Files')\n"
            "@ns.route('/<name>')\n"
            "class File(Resource):\n"
            "    def put(self, name): return name\n"
        ),
        "ns_jobs.py": (
            "from flask_restx import Namespace, Resource\n"
            "jobs = Namespace('jobs', path='/own-jobs/')\n"
            "@jobs.route('/')\n"
            "class Jobs(Resource):\n"
            "    def get(self): return []\n"
        ),
        "ns_tags.py": (
            "from flask_restx import Namespace, Resource\n"
            "tags = Namespace('tags')\n"
            "@tags.route('/x')\n"
            "class Tags(Resource):\n"
            "    def get(self): return []\n"
        ),
        "app.py": (
            "from flask import Flask\n"
            "from flask_restx import Api\n"
            "from ns_files import ns\n"
            "from ns_jobs import jobs\n"
            "from ns_tags import tags\n"
            "app = Flask(__name__)\n"
            "api = Api(app, prefix='/api')\n"
            "api.add_namespace(ns)\n"
            "api.add_namespace(jobs)\n"
            "api.add_namespace(tags, path='/v2/tags')\n"
        ),
    }
    for name, src in files.items():
        (tmp_path / name).write_text(src)
    got = {(m, p) for _, _, _, m, p in authz.py_routes(tmp_path)}
    assert got == {
        ("PUT", "/api/files/<name>"),
        ("GET", "/api/own-jobs/"),
        ("GET", "/api/v2/tags/x"),
    }


def test_py_routes_skips_reading_files_already_parsed(tmp_path, monkeypatch):
    import ast

    src = "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/ping')\ndef ping():\n    return {}\n"
    (tmp_path / "app.py").write_text(src, encoding="utf-8")
    trees = {"app.py": ast.parse(src)}
    read_calls: list[Path] = []
    real_read = opengrep.read_source

    def tracking_read(path, root):
        read_calls.append(Path(path))
        return real_read(path, root)

    monkeypatch.setattr(opengrep, "read_source", tracking_read)
    got = {(m, p) for _, _, _, m, p in authz.py_routes(tmp_path, trees)}
    assert got == {("GET", "/ping")}
    assert read_calls == []


# ---------------------------------------------------------------------------
# Python: a route with no login in an app whose routes otherwise require one (CWE-306)
# ---------------------------------------------------------------------------

OPEN_DEPS = """from fastapi import Depends, Header, HTTPException


def get_current_user(authorization: str = Header("")):
    if not authorization:
        raise HTTPException(401)
    return authorization


def get_db():
    yield None
"""

OPEN_ROUTES = """from fastapi import APIRouter, Depends

from app.deps import get_current_user, get_db

router = APIRouter(prefix="/api")


@router.get("/notes")
def list_notes(user=Depends(get_current_user)):
    return []


@router.post("/notes")
def add_note(text: str, user=Depends(get_current_user)):
    return text


@router.delete("/notes/{note_id}")
def drop_note(note_id: str, user=Depends(get_current_user)):
    return note_id


%s
"""

OPEN_MAIN = """from fastapi import FastAPI

from app.routes import router

app = FastAPI()
app.include_router(router)
%s
"""


def _open_app(tmp_path: Path, routes: str, main: str = "") -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "deps.py").write_text(OPEN_DEPS)
    (tmp_path / "app" / "routes.py").write_text(OPEN_ROUTES % routes)
    (tmp_path / "app" / "main.py").write_text(OPEN_MAIN % main)
    return tmp_path


def _open_found(root: Path) -> set[tuple[str, int]]:
    return {(f.sink.file, f.sink.line) for f in authz.scan_py(root) if f.rule == authz.AUTHN_RULE}


UPLOAD = """@router.post("/files/upload")  # expect
def upload(name: str, db=Depends(get_db)):
    return name
"""


def test_py_route_without_login_among_protected_routes_is_reported(tmp_path):
    root = _open_app(tmp_path, UPLOAD)
    assert _open_found(root) == _py_expected(root) == {("app/routes.py", 23)}


def test_py_route_without_login_finding_shape(tmp_path):
    root = _open_app(tmp_path, UPLOAD)
    [f] = [f for f in authz.scan_py(root) if f.rule == authz.AUTHN_RULE]
    assert f.cwe == "CWE-306"
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.severity == Severity.medium
    assert f.source_kind.value == "http_input"
    assert "POST /api/files/upload" in f.message
    assert [(s.file, s.line) for s in f.flow] == [("app/routes.py", 24), ("app/routes.py", 23)]


def test_py_public_routes_are_not_reported(tmp_path):
    routes = """@router.get("/health")
def health():
    return "ok"


@router.get("/utils/health-check/")
def health_check():
    return True


@router.post("/auth/login")
def login(name: str, password: str):
    return name
"""
    root = _open_app(tmp_path, routes, '\n\n@app.get("/")\ndef index():\n    return "hi"\n')
    assert _open_found(root) == set()


def test_py_extended_public_segments_are_exempt_but_webhooks_are_not(tmp_path):
    routes = """@router.get("/favicon.svg")
def favicon():
    return ""


@router.get("/sitemap.xml")
def sitemap():
    return ""


@router.get("/public/widgets/{widget_id}/config")
def public_widget(widget_id: str):
    return widget_id


@router.get("/captcha/config")
def captcha_config():
    return {}


@router.get("/tos")
def tos():
    return ""


@router.get("/privacy")
def privacy():
    return ""


@router.post("/webhook/unlink/{github_id}")
def unlink_webhook(github_id: str):
    return github_id


@router.put("/admin/tos")
def update_tos(body: str):
    return body


@router.patch("/users/{user_id}/privacy")
def update_privacy(user_id: str):
    return user_id
"""
    root = _open_app(tmp_path, routes)
    findings = [f for f in authz.scan_py(root) if f.rule == authz.AUTHN_RULE]
    messages = "\n".join(f.message for f in findings)
    assert len(findings) == 3
    assert "/webhook/unlink/" in messages
    assert "/admin/tos" in messages
    assert "/privacy" in messages


def test_py_open_routes_in_an_app_mostly_without_login_are_not_reported(tmp_path):
    routes = "\n\n".join(
        f'@router.get("/public/{n}")\ndef page_{n}():\n    return {n}\n' for n in range(4)
    )
    root = _open_app(tmp_path, routes)
    assert _open_found(root) == set()


def test_py_route_checking_a_key_itself_is_not_reported(tmp_path):
    routes = """@router.post("/files/upload")
def upload(name: str, x_api_key: str = Header("")):
    if x_api_key != KEY:
        raise HTTPException(403)
    return name
"""
    root = _open_app(tmp_path, routes)
    assert _open_found(root) == set()


def test_py_route_with_an_unknown_guard_dependency_is_not_reported(tmp_path):
    routes = """@router.post("/files/upload")
def upload(name: str, ok=Depends(require_write_access)):
    return name
"""
    root = _open_app(tmp_path, routes)
    assert _open_found(root) == set()


def test_py_app_wide_auth_middleware_reports_nothing(tmp_path):
    main = "app.add_middleware(AuthMiddleware)\n"
    root = _open_app(tmp_path, UPLOAD.replace("  # expect", ""), main)
    assert _open_found(root) == set()


def test_py_flask_view_without_login_required_is_reported(tmp_path):
    (tmp_path / "views.py").write_text(
        """from flask import Blueprint, request
from flask_login import login_required

bp = Blueprint("notes", __name__, url_prefix="/notes")


@bp.route("/")
@login_required
def index():
    return "[]"


@bp.route("/<int:note_id>")
@login_required
def show(note_id):
    return str(note_id)


@bp.route("/export", methods=["POST"])  # expect
def export():
    return request.form["fmt"]
"""
    )
    assert _open_found(tmp_path) == _py_expected(tmp_path)
    assert _py_expected(tmp_path)


def test_py_route_behind_a_hook_that_checks_auth_is_not_reported(tmp_path):
    (tmp_path / "views.py").write_text(
        """from flask import Blueprint, abort, request
from flask_login import current_user, login_required

bp = Blueprint("notes", __name__, url_prefix="/notes")


@bp.before_request
def gate():
    if request.endpoint == "notes.export" and not current_user.is_authenticated:
        abort(401)


@bp.route("/a")
@login_required
def a():
    return "a"


@bp.route("/b")
@login_required
def b():
    return "b"


@bp.route("/export", methods=["POST"])
def export():
    return request.form["fmt"]
"""
    )
    assert _open_found(tmp_path) == set()


# ---------------------------------------------------------------------------
# Python: an MCP server over HTTP with no auth, and FastMCP custom routes (CWE-306)
# Shapes from the MCP Python SDK (mcp.server.fastmcp, checked on 1.25) and fastmcp
# (checked on the 4.2 docs): both default to host 127.0.0.1, take auth in the
# constructor, and never put a custom_route behind the server's auth.
# ---------------------------------------------------------------------------


def _mcp_findings(tmp_path, files, rule):
    for name, src in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(src)
    return [f for f in authz.scan_py(tmp_path) if f.rule == rule]


@pytest.mark.parametrize(
    "server",
    [
        # MCP SDK: host in the constructor, transport at run().
        "mcp = FastMCP('demo', host='0.0.0.0')\nmcp.run(transport='streamable-http')\n",
        # fastmcp: host at run().
        "mcp = FastMCP('demo')\nmcp.run(transport='http', host='0.0.0.0', port=8000)\n",
        "mcp = FastMCP('demo')\nmcp.run('sse', host='0.0.0.0')\n",
        # The HTTP app served by uvicorn, directly or through a variable.
        "mcp = FastMCP('demo')\nuvicorn.run(mcp.http_app(), host='0.0.0.0')\n",
        "mcp = FastMCP('demo')\napp = mcp.streamable_http_app()\nuvicorn.run(app, host='::')\n",
        # auth=None is no auth.
        "mcp = FastMCP('demo', auth=None)\nmcp.run(transport='http', host='0.0.0.0')\n",
        # A host read from the environment ships with its default.
        "mcp = FastMCP('demo')\nmcp.run(transport='http', host=os.getenv('HOST', '0.0.0.0'))\n",
        "mcp = FastMCP('demo')\nmcp.run('http', host=os.environ.get('HOST', '0.0.0.0'))\n",
    ],
)
def test_mcp_server_over_http_without_auth_on_all_interfaces_is_reported(tmp_path, server):
    src = "import os, uvicorn\nfrom fastmcp import FastMCP\n" + server
    [f] = _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_HTTP_RULE)
    assert (f.cwe, f.evidence_tier, f.base_severity) == (
        "CWE-306",
        EvidenceTier.pattern_only,
        Severity.medium,
    )
    assert f.flow[0].line == 3 and f.flow[-1].file == "server.py"


@pytest.mark.parametrize(
    "server",
    [
        "mcp = FastMCP('demo', host='0.0.0.0', auth=AuthSettings(issuer_url='https://a'))\n"
        "mcp.run(transport='streamable-http')\n",
        "mcp = FastMCP('demo', token_verifier=Verifier())\nmcp.run('http', host='0.0.0.0')\n",
        "mcp = FastMCP('demo', auth=provider)\nmcp.run(transport='http', host='0.0.0.0')\n",
        "mcp = FastMCP('demo')\nmcp.run(transport='http')\n",  # default 127.0.0.1
        "mcp = FastMCP('demo')\nmcp.run(transport='http', host='127.0.0.1')\n",
        "mcp = FastMCP('demo')\nmcp.run()\n",  # stdio
        "mcp = FastMCP('demo')\nmcp.run(transport='http', host=os.environ['HOST'])\n",
        "mcp = FastMCP('demo')\nmcp.run(transport='http', host=os.getenv('HOST', '127.0.0.1'))\n",
        "mcp = FastMCP('demo')\nmcp.run(transport='http', host=os.getenv('HOST'))\n",
        "mcp = FastMCP('demo')\nuvicorn.run(mcp.http_app())\n",  # uvicorn's default 127.0.0.1
        "mcp = FastMCP('demo')\n"
        "app = mcp.http_app(middleware=[Middleware(BearerAuthMiddleware)])\n"
        "uvicorn.run(app, host='0.0.0.0')\n",
    ],
)
def test_mcp_server_with_auth_or_on_localhost_is_not_reported(tmp_path, server):
    src = "import os\nimport uvicorn\nfrom fastmcp import FastMCP\n" + server
    assert _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_HTTP_RULE) == []


def test_mcp_server_run_from_another_module_is_reported(tmp_path):
    files = {
        "pkg/__init__.py": "",
        "pkg/server.py": "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('demo')\n",
        "pkg/main.py": (
            "from pkg.server import mcp\n"
            "def main():\n"
            "    mcp.run(transport='sse', host='0.0.0.0')\n"
        ),
    }
    [f] = _mcp_findings(tmp_path, files, authz.MCP_HTTP_RULE)
    assert (f.flow[0].file, f.flow[-1].file, f.flow[-1].line) == ("pkg/server.py", "pkg/main.py", 3)


def test_mcp_custom_write_route_without_auth_is_reported_with_its_entry(tmp_path):
    src = (
        "from fastmcp import FastMCP\n"
        "mcp = FastMCP('demo', auth=provider)\n"
        "@mcp.custom_route('/api/settings/tools', methods=['POST', 'GET'])\n"
        "async def save_tools(request):\n"
        "    data = await request.json()\n"
        "    return store(data)\n"
    )
    [f] = _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_ROUTE_RULE)
    assert f.cwe == "CWE-306" and f.flow[0].line == 4
    [e] = f.entries
    assert (e.kind, e.framework, e.methods, e.path) == (
        "http",
        "fastmcp",
        ["POST", "GET"],
        "/api/settings/tools",
    )


@pytest.mark.parametrize(
    "route",
    [
        "@mcp.custom_route('/api/items', methods=['GET'])\nasync def h(request): return 1\n",
        "@mcp.custom_route('/health', methods=['POST'])\nasync def h(request): return 1\n",
        "@mcp.custom_route('/oauth/callback', methods=['POST'])\nasync def h(request): return 1\n",
        "@mcp.custom_route('/api/items', methods=['POST'])\n"
        "async def h(request):\n"
        "    if request.headers.get('Authorization') != KEY: return deny()\n"
        "    return 1\n",
    ],
)
def test_mcp_custom_routes_that_read_public_or_check_auth_are_not_reported(tmp_path, route):
    src = "from fastmcp import FastMCP\nmcp = FastMCP('demo')\n" + route
    assert _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_ROUTE_RULE) == []


def test_mcp_custom_route_registered_by_a_call_on_any_server_object(tmp_path):
    """`server.custom_route(path, methods=...)(handler)`, the server held on an attribute
    or passed in: custom_route is FastMCP's own name, so any receiver counts."""
    src = (
        "async def save(request):\n"
        "    return store(await request.json())\n"
        "def register(mcp):\n"
        "    mcp.custom_route('/api/items', methods=['POST'])(save)\n"
        "    mcp.custom_route('/api/items', methods=['GET'])(save)\n"
        "    mcp.custom_route('/api/other', methods=['POST'])(HANDLERS['x'])\n"
    )
    [f] = _mcp_findings(tmp_path, {"routes.py": src}, authz.MCP_ROUTE_RULE)
    assert (f.flow[0].line, f.flow[-1].line, f.entries[0].path) == (1, 4, "/api/items")


# Settings and handlers reached through one step of indirection: a config object built
# by a loader, auth left None unless a branch sets it, and handlers from a dict table.
CONFIG = (
    "import os\n"
    "from dataclasses import dataclass\n"
    "@dataclass\n"
    "class ServerConfig:\n"
    "    transport: str = 'http'\n"
    "    host: str = {class_host!r}\n"
    "    oauth: bool = False\n"
    "def load_server_config() -> ServerConfig:\n"
    "    return ServerConfig({loader})\n"
)


@pytest.mark.parametrize(
    "class_host, loader",
    [
        # The loader passes env reads whose defaults ship.
        ("127.0.0.1", "transport=os.getenv('T', 'http').lower(), host=os.getenv('H', '0.0.0.0')"),
        # The loader passes nothing: the field defaults ship.
        ("0.0.0.0", ""),
    ],
)
def test_mcp_server_configured_by_a_loaded_config_object_is_reported(tmp_path, class_host, loader):
    files = {
        "pkg/__init__.py": "",
        "pkg/config.py": CONFIG.format(class_host=class_host, loader=loader),
        "pkg/server.py": (
            "from fastmcp import FastMCP\n"
            "from pkg.config import load_server_config\n"
            "server_config = load_server_config()\n"
            "_auth = None\n"
            "if server_config.oauth:\n"
            "    _auth = OAuthProxy()\n"
            "mcp = FastMCP('demo', auth=_auth)\n"
            "def main():\n"
            "    if server_config.transport == 'stdio':\n"
            "        mcp.run(transport=server_config.transport)\n"
            "    else:\n"
            "        mcp.run(transport=server_config.transport, host=server_config.host)\n"
        ),
    }
    [f] = _mcp_findings(tmp_path, files, authz.MCP_HTTP_RULE)
    assert (f.flow[0].line, f.flow[-1].line) == (7, 12)


@pytest.mark.parametrize(
    "class_host, loader, auth",
    [
        # The loader's default wins over the field's.
        ("0.0.0.0", "host=os.getenv('H', '127.0.0.1')", "None"),
        ("127.0.0.1", "", "None"),
        # Auth built unconditionally is auth.
        ("0.0.0.0", "", "OAuthProxy()"),
    ],
)
def test_mcp_server_config_object_on_localhost_or_with_auth_is_not_reported(
    tmp_path, class_host, loader, auth
):
    files = {
        "pkg/__init__.py": "",
        "pkg/config.py": CONFIG.format(class_host=class_host, loader=loader),
        "pkg/server.py": (
            "from fastmcp import FastMCP\n"
            "from pkg.config import load_server_config\n"
            "server_config = load_server_config()\n"
            f"_auth = {auth}\n"
            "mcp = FastMCP('demo', auth=_auth)\n"
            "mcp.run(transport=server_config.transport, host=server_config.host)\n"
        ),
    }
    assert _mcp_findings(tmp_path, files, authz.MCP_HTTP_RULE) == []


def test_mcp_custom_route_handler_from_a_factory_built_table_is_reported(tmp_path):
    src = (
        "def build_handlers(server):\n"
        "    async def _save(request):\n"
        "        return store(await request.json())\n"
        "    async def _locked(request):\n"
        "        if request.headers.get('Authorization') != KEY: return deny()\n"
        "        return store(await request.json())\n"
        "    handlers: dict = {'save': _save, 'locked': _locked}\n"
        "    return handlers\n"
        "def register(mcp, server, prefix):\n"
        "    handlers = build_handlers(server)\n"
        "    mcp.custom_route('/api/settings/tools', methods=['POST'])(handlers['save'])\n"
        "    mcp.custom_route(f'{prefix}/api/locked', methods=['POST'])(handlers['locked'])\n"
        "    mcp.custom_route('/api/gone', methods=['POST'])(handlers['missing'])\n"
    )
    [f] = _mcp_findings(tmp_path, {"routes.py": src}, authz.MCP_ROUTE_RULE)
    assert (f.flow[0].line, f.flow[-1].line, f.entries[0].path) == (2, 11, "/api/settings/tools")


def test_mcp_custom_route_handler_from_a_literal_table_is_reported(tmp_path):
    src = (
        "async def save(request):\n"
        "    return store(await request.json())\n"
        "HANDLERS = {'save': save}\n"
        "def register(mcp):\n"
        "    mcp.custom_route('/api/items', methods=['POST'])(HANDLERS['save'])\n"
    )
    [f] = _mcp_findings(tmp_path, {"routes.py": src}, authz.MCP_ROUTE_RULE)
    assert (f.flow[0].line, f.flow[-1].line) == (1, 5)


def test_mcp_table_factory_whose_handlers_return_dicts_still_resolves(tmp_path):
    src = (
        "def build():\n"
        "    async def save(request):\n"
        "        return {'ok': store(await request.json())}\n"
        "    handlers = {'save': save}\n"
        "    return handlers\n"
        "def other():\n"
        "    handlers = dict()\n"
        "    return handlers\n"
        "def register(mcp):\n"
        "    handlers = build()\n"
        "    mcp.custom_route('/api/items', methods=['POST'])(handlers['save'])\n"
        "    mcp.custom_route(f'{SECRET}/api/items', methods=['POST'])(handlers['save'])\n"
    )
    [f] = _mcp_findings(tmp_path, {"routes.py": src}, authz.MCP_ROUTE_RULE)
    assert (f.flow[0].line, f.flow[-1].line) == (2, 11)


def test_mcp_self_referencing_table_does_not_recurse(tmp_path):
    src = (
        "handlers = handlers['make']()\n"
        "def register(mcp):\n"
        "    mcp.custom_route('/api/items', methods=['POST'])(handlers['x'])\n"
    )
    assert _mcp_findings(tmp_path, {"routes.py": src}, authz.MCP_ROUTE_RULE) == []


@pytest.mark.parametrize(
    "setup",
    [
        # Set on both paths.
        "_auth = None\nif cfg.oauth:\n    _auth = A()\nelse:\n    _auth = B()\n",
        # Set by a function at run time.
        "_auth = None\ndef init():\n    global _auth\n    _auth = A()\n",
    ],
)
def test_mcp_auth_set_on_every_path_is_not_reported(tmp_path, setup):
    src = (
        "from fastmcp import FastMCP\n" + setup + "mcp = FastMCP('demo', auth=_auth)\n"
        "mcp.run(transport='http', host='0.0.0.0')\n"
    )
    assert _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_HTTP_RULE) == []


def test_mcp_config_passed_by_position_is_not_followed(tmp_path):
    src = (
        "import os\nfrom fastmcp import FastMCP\n"
        "class Cfg:\n    host: str = '0.0.0.0'\n"
        "def load():\n    return Cfg(os.getenv('H', '127.0.0.1'))\n"
        "cfg = load()\n"
        "mcp = FastMCP('demo')\n"
        "mcp.run(transport='http', host=cfg.host)\n"
    )
    assert _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_HTTP_RULE) == []


def test_mcp_unresolved_transport_keeps_the_method_default(tmp_path):
    src = (
        "from fastmcp import FastMCP\nmcp = FastMCP('demo')\n"
        "async def main(args):\n"
        "    await mcp.run_http_async(transport=args.transport, host='0.0.0.0')\n"
    )
    assert len(_mcp_findings(tmp_path, {"server.py": src}, authz.MCP_HTTP_RULE)) == 1


def test_mcp_constructor_host_resolves_in_the_server_file(tmp_path):
    files = {
        "pkg/__init__.py": "",
        "pkg/server.py": (
            "from fastmcp import FastMCP\n"
            "class Settings:\n    host: str = '0.0.0.0'\n"
            "settings = Settings()\n"
            "mcp = FastMCP('demo', host=settings.host)\n"
        ),
        "pkg/main.py": "from pkg.server import mcp\nmcp.run(transport='sse')\n",
    }
    [f] = _mcp_findings(tmp_path, files, authz.MCP_HTTP_RULE)
    assert f.flow[-1].file == "pkg/main.py"


# Settings read as attributes of a config class itself, not of an instance: Flask's
# documented config pattern (`class Config: HOST = os.environ.get(...)`).
CLASS_CONFIG = "import os\nclass Config:\n    HOST = {host}\n    PORT = 8000\n"


@pytest.mark.parametrize(
    "host, reported",
    [
        ("os.environ.get('HOST', '0.0.0.0')", True),
        ("'0.0.0.0'", True),
        ("os.environ.get('HOST', '127.0.0.1')", False),
        ("os.environ['HOST']", False),  # no shipped value
    ],
    ids=["env-default-public", "literal-public", "env-default-loopback", "env-no-default"],
)
def test_mcp_host_read_from_a_config_class_attribute(tmp_path, host, reported):
    files = {
        "pkg/__init__.py": "",
        "pkg/config.py": CLASS_CONFIG.format(host=host),
        "pkg/server.py": (
            "from fastmcp import FastMCP\n"
            "from pkg.config import Config\n"
            "mcp = FastMCP('demo')\n"
            "mcp.run(transport='http', host=Config.HOST)\n"
        ),
    }
    assert len(_mcp_findings(tmp_path, files, authz.MCP_HTTP_RULE)) == int(reported)


def test_lowlevel_mcp_host_from_a_config_class_imported_inside_the_function(tmp_path):
    files = {
        "pkg/__init__.py": "",
        "pkg/config.py": CLASS_CONFIG.format(host="os.getenv('HOST', '0.0.0.0')"),
        "pkg/server.py": _lowlevel_sse(
            "    from .config import Config\n"
            "    uvicorn.run(app, host=Config.HOST, port=Config.PORT)\n"
        ),
    }
    [f] = _mcp_findings(tmp_path, files, authz.MCP_HTTP_RULE)
    assert f.flow[-1].file == "pkg/server.py" and "0.0.0.0" in f.message


# A low-level MCP server (mcp.server.Server) wired into a Starlette app by hand, as the
# SDK's low-level examples do: SseServerTransport or StreamableHTTPSessionManager, served
# by uvicorn.


def _lowlevel_sse(
    serve="    uvicorn.run(app, host='0.0.0.0', port=8000)\n",
    check="",
    post="sse.handle_post_message",
    middleware="[]",
):
    return (
        "import os\n"
        "import uvicorn\n"
        "from mcp.server import Server\n"
        "from mcp.server.sse import SseServerTransport\n"
        "from starlette.applications import Starlette\n"
        "from starlette.middleware import Middleware\n"
        "from starlette.routing import Mount, Route\n"
        "server = Server('demo')\n"
        "def main():\n"
        "    sse = SseServerTransport('/messages/')\n"
        "    async def handle_sse(request):\n"
        f"{check}"
        "        async with sse.connect_sse(request.scope, request.receive, request._send) as s:\n"
        "            await server.run(s[0], s[1], server.create_initialization_options())\n"
        "    app = Starlette(\n"
        f"        routes=[Route('/sse', endpoint=handle_sse), Mount('/messages/', app={post})],\n"
        f"        middleware={middleware},\n"
        "    )\n"
        f"{serve}"
    )


LOWLEVEL_HTTP = """import contextlib
import uvicorn
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.routing import Mount

server = Server("demo")
session_manager = StreamableHTTPSessionManager(app=server, stateless=True)


async def handle_mcp(scope, receive, send):
    await session_manager.handle_request(scope, receive, send)


@contextlib.asynccontextmanager
async def lifespan(app):
    async with session_manager.run():
        yield


app = Starlette(routes=[Mount("/mcp", app=handle_mcp)], lifespan=lifespan)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=3000)
"""


def _line(src: str, text: str) -> int:
    return next(i for i, line in enumerate(src.splitlines(), 1) if text in line)


@pytest.mark.parametrize(
    "src, served",
    [
        (_lowlevel_sse(), "uvicorn.run"),
        # The host from the environment through a local name, served by uvicorn.Server.
        (
            _lowlevel_sse(
                "    host = os.getenv('MCP_HOST', '0.0.0.0')\n"
                "    config = uvicorn.Config(app, host=host, port=8000)\n"
                "    uvicorn.Server(config).run()\n"
            ),
            "uvicorn.Config",
        ),
        # Starlette's AuthenticationMiddleware sets request.user and refuses nothing.
        (
            _lowlevel_sse(middleware="[Middleware(AuthenticationMiddleware, backend=B())]"),
            "uvicorn.run",
        ),
        # A handler that names a session is not an auth check.
        (LOWLEVEL_HTTP, "uvicorn.run"),
        (
            _lowlevel_sse(
                check="        if request.query_params.get('session_id') is None:\n"
                "            return Response(status_code=400)\n"
            ),
            "uvicorn.run",
        ),
    ],
    ids=["sse", "sse-env-host", "identify-only-middleware", "streamable-http", "session-test"],
)
def test_lowlevel_mcp_server_over_http_without_auth_is_reported(tmp_path, src, served):
    [f] = _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_HTTP_RULE)
    assert (f.cwe, f.evidence_tier, f.base_severity) == (
        "CWE-306",
        EvidenceTier.pattern_only,
        Severity.medium,
    )
    transport = "SseServerTransport(" if "SseServerTransport(" in src else "SessionManager("
    assert (f.flow[0].line, f.flow[-1].line) == (_line(src, transport), _line(src, served))
    assert "0.0.0.0" in f.message


@pytest.mark.parametrize(
    "src",
    [
        _lowlevel_sse("    uvicorn.run(app, host='127.0.0.1')\n"),
        _lowlevel_sse("    uvicorn.run(app)\n"),  # uvicorn's default 127.0.0.1
        _lowlevel_sse("    uvicorn.run(app, host=os.environ['HOST'])\n"),
        _lowlevel_sse("    run_stdio(server)\n"),
        # The handler checks a token.
        _lowlevel_sse(
            check="        if request.headers.get('Authorization') != EXPECTED:\n"
            "            return Response(status_code=401)\n"
        ),
        # The message route is wrapped in the SDK's RequireAuthMiddleware.
        _lowlevel_sse(post="RequireAuthMiddleware(sse.handle_post_message, [], None)"),
        # An auth middleware on the app.
        _lowlevel_sse(middleware="[Middleware(BearerTokenMiddleware)]"),
        # The host is the caller's choice.
        _lowlevel_sse(
            "    serve(app, '127.0.0.1')\nhost = '0.0.0.0'\n"
            "def serve(app, host):\n    uvicorn.run(app, host=host)\n"
        ),
        # A public app served from another function than the MCP transport.
        _lowlevel_sse(
            "    uvicorn.run(app, host='127.0.0.1')\n"
            "def metrics():\n    uvicorn.run(Starlette(routes=[]), host='0.0.0.0')\n"
        ),
    ],
    ids=[
        "localhost",
        "default-host",
        "env-host-no-default",
        "stdio",
        "handler-checks",
        "route-wrapped",
        "auth-middleware",
        "host-parameter",
        "other-app",
    ],
)
def test_lowlevel_mcp_server_with_auth_or_on_localhost_is_not_reported(tmp_path, src):
    assert _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_HTTP_RULE) == []


CUSTOM_STOP = (
    "@mcp.custom_route('/api/stop', ['DELETE'])\nasync def stop(request):\n    return drop_all()\n"
)


def test_mcp_custom_route_is_reported_when_the_auth_middleware_only_identifies(tmp_path):
    """Starlette's AuthenticationMiddleware, added to a FastMCP subclass's app, sets
    request.user and lets every request through: it does not cover a custom route."""
    src = (
        "from fastmcp import FastMCP\n"
        "from starlette.middleware.authentication import AuthenticationMiddleware\n"
        "class Server(FastMCP):\n"
        "    def http_app(self):\n"
        "        app = super().http_app()\n"
        "        app.add_middleware(AuthenticationMiddleware, backend=BearerAuthBackend(v))\n"
        "        return app\n"
        "mcp = Server('demo')\n" + CUSTOM_STOP
    )
    [f] = _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_ROUTE_RULE)
    assert f.flow[-1].line == _line(src, "custom_route")


def test_mcp_custom_route_behind_a_repo_class_named_authentication_middleware(tmp_path):
    """An app's own class of that name is not Starlette's: it counts by its name."""
    src = (
        "from fastmcp import FastMCP\n"
        "class AuthenticationMiddleware:\n"
        "    async def __call__(self, scope, receive, send):\n"
        "        await check(scope)\n"
        "mcp = FastMCP('demo')\n"
        "app = mcp.http_app()\n"
        "app.add_middleware(AuthenticationMiddleware)\n" + CUSTOM_STOP
    )
    assert _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_ROUTE_RULE) == []


@pytest.mark.parametrize(
    "dispatch, reported",
    [
        (
            "        if request.headers.get('x-key') != KEY:\n"
            "            return JSONResponse({}, status_code=401)\n",
            False,
        ),
        (
            "        if request.url.hostname not in LOCAL:\n"
            "            return JSONResponse({}, status_code=status.HTTP_403_FORBIDDEN)\n",
            False,
        ),
        ("        log(request.url.path)\n", True),  # refuses nothing
    ],
    ids=["answers-401", "answers-403", "logs-only"],
)
def test_mcp_custom_route_behind_a_repo_middleware_that_refuses(tmp_path, dispatch, reported):
    """A middleware class in the repo counts as auth when its code answers 401 or 403,
    whatever it is named."""
    src = (
        "from fastmcp import FastMCP\n"
        "class RouteCheck(BaseHTTPMiddleware):\n"
        "    async def dispatch(self, request, call_next):\n"
        f"{dispatch}"
        "        return await call_next(request)\n"
        "mcp = FastMCP('demo')\n"
        "app = mcp.http_app()\n"
        "app.add_middleware(RouteCheck)\n" + CUSTOM_STOP
    )
    found = _mcp_findings(tmp_path, {"server.py": src}, authz.MCP_ROUTE_RULE)
    assert len(found) == int(reported)


# An auth check skipped when its secret is not configured, where the secret ships empty
# (openviking's bot API key, nextcloud-mcp-server's webhook secret).
UNSET_CONFIG = """from dataclasses import dataclass
from pydantic import Field


@dataclass
class ChannelConfig:
    api_key: str = ""


class Settings:
    webhook_secret: str | None = None


class ProviderConfig:
    api_key: str | None = Field(default=None, description="API key")
"""

UNSET_DEPENDENCY = """import secrets
from fastapi import APIRouter, Depends, Header, HTTPException

router = APIRouter()


class Channel:
    def __init__(self, config):
        self.config = config

    def make_router(self):
        channel = self

        async def verify_api_key(x_api_key: str | None = Header(None)) -> bool:
            if not channel.config.api_key:
                return True
            if not x_api_key:
                raise HTTPException(status_code=401, detail="key required")
            if not secrets.compare_digest(x_api_key, channel.config.api_key):
                raise HTTPException(status_code=403, detail="bad key")
            return True

        @router.get("/sessions")
        async def sessions(ok: bool = Depends(verify_api_key)):
            return []
"""

UNSET_HANDLER = """import hmac
from starlette.responses import JSONResponse
from app.config import get_settings


async def handle_webhook(request):
    secret = get_settings().webhook_secret
    if secret:
        provided = request.headers.get("authorization", "").encode()
        expected = f"Bearer {secret}".encode()
        if not hmac.compare_digest(provided, expected):
            return JSONResponse({"status": "unauthorized"}, status_code=401)
    else:
        warn_once()
    payload = await request.json()
    return queue(payload)
"""

UNSET_ENV = """import os
from flask import Flask, abort, request

app = Flask(__name__)
TOKEN = os.environ.get("ADMIN_TOKEN", "")


@app.post("/admin/reset")
def reset():
    if TOKEN:
        if request.headers.get("x-token") != TOKEN:
            abort(401)
    return wipe()
"""


def _unset_findings(tmp_path, files):
    files = {"app/__init__.py": "", "app/config.py": UNSET_CONFIG, **files}
    return _mcp_findings(tmp_path, files, authz.UNSET_RULE)


@pytest.mark.parametrize(
    ("src", "line", "secret"),
    [
        (UNSET_DEPENDENCY, 15, "channel.config.api_key"),
        (UNSET_HANDLER, 8, "secret"),
        (UNSET_ENV, 10, "TOKEN"),
    ],
)
def test_auth_check_skipped_when_an_empty_by_default_secret_is_unset(tmp_path, src, line, secret):
    [f] = _unset_findings(tmp_path, {"app/routes.py": src})
    assert (f.cwe, f.severity.value, f.evidence_tier.value) == ("CWE-306", "medium", "pattern-only")
    assert (f.sink.file, f.sink.line) == ("app/routes.py", line)
    assert secret in f.message


@pytest.mark.parametrize(
    ("src", "old", "new"),
    [
        # Fails closed when the secret is missing.
        (
            UNSET_DEPENDENCY,
            "                return True\n",
            "                raise HTTPException(503)\n",
        ),
        (
            UNSET_HANDLER,
            "        warn_once()\n",
            "        return JSONResponse({}, status_code=403)\n",
        ),
        (
            UNSET_DEPENDENCY,
            "                return True\n",
            "                return JSONResponse({}, status_code=503)\n",
        ),
        # A config check that raises, not an HTTP auth check.
        (UNSET_ENV, "            abort(401)\n", "            raise ValueError('bad token')\n"),
        # The guarded block compares nothing to the secret, or rejects nothing.
        (UNSET_HANDLER, "if not hmac.compare_digest(provided, expected):", "if not provided:"),
        (UNSET_ENV, "            abort(401)\n", "            log()\n"),
        # The secret ships with a value.
        (UNSET_ENV, 'get("ADMIN_TOKEN", "")', 'get("ADMIN_TOKEN", "x")'),
    ],
)
def test_auth_check_not_reported_when_it_fails_closed_or_checks_nothing(tmp_path, src, old, new):
    assert old in src
    assert _unset_findings(tmp_path, {"app/routes.py": src.replace(old, new)}) == []


def test_early_return_after_the_check_is_not_reported(tmp_path):
    early = "            if not channel.config.api_key:\n                return True\n"
    last = '                raise HTTPException(status_code=403, detail="bad key")\n'
    src = UNSET_DEPENDENCY.replace(early, "").replace(last, last + early)
    assert _unset_findings(tmp_path, {"app/routes.py": src}) == []


@pytest.mark.parametrize(
    ("src", "old", "new"),
    [
        (UNSET_DEPENDENCY, 'api_key: str = ""', 'api_key: str = "changeme"'),
        (UNSET_HANDLER, "webhook_secret: str | None = None", 'webhook_secret: str = "s3cret"'),
        # A config class that requires the key (no default).
        (
            UNSET_DEPENDENCY,
            'class ChannelConfig:\n    api_key: str = ""',
            "class ChannelConfig:\n    api_key: str",
        ),
    ],
)
def test_auth_check_not_reported_when_the_config_ships_a_secret(tmp_path, src, old, new):
    files = {
        "app/__init__.py": "",
        "app/config.py": UNSET_CONFIG.replace(old, new),
        "app/routes.py": src,
    }
    assert _mcp_findings(tmp_path, files, authz.UNSET_RULE) == []


def test_a_number_in_an_ordinary_call_is_not_a_refusal(tmp_path):
    src = UNSET_DEPENDENCY.replace(
        "                return True\n",
        "                log.debug('open', 500)\n                return True\n",
        1,
    )
    assert len(_unset_findings(tmp_path, {"app/routes.py": src})) == 1


def test_secret_with_no_known_default_is_not_reported(tmp_path):
    src = UNSET_HANDLER.replace("get_settings().webhook_secret", "load_secret()")
    assert _unset_findings(tmp_path, {"app/routes.py": src}) == []


def test_lazy_trees_respects_lru_bound_and_matches_findings(tmp_path):
    for i in range(6):
        (tmp_path / f"mod_{i}.py").write_text(
            f"def helper_{i}(x):\n    return x\n", encoding="utf-8"
        )
    trees = authz._LazyTrees(tmp_path, maxsize=2)
    for i in range(6):
        assert trees[f"mod_{i}.py"] is not None
        assert len(trees._cache) <= 2
    assert list(trees._cache.keys()) == ["mod_4.py", "mod_5.py"]
    # Accessing mod_4 refreshes it to MRU so mod_5 gets evicted next.
    assert trees["mod_4.py"] is not None
    assert trees["mod_0.py"] is not None
    assert list(trees._cache.keys()) == ["mod_4.py", "mod_0.py"]

    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "app = FastAPI()\n"
        "def get_current_user(): return {'id': 1}\n"
        "@app.get('/admin/items', dependencies=[Depends(get_current_user)])\n"
        "def admin_items(q: str):\n"
        "    return q\n",
        encoding="utf-8",
    )
    findings = authz.scan_py(tmp_path)
    assert any(
        f.rule == "py-privileged-route-login-only" and f.sink.file == "app.py" and f.sink.line == 4
        for f in findings
    )


def test_separate_apps_not_pooled_and_options_skipped(tmp_path):
    (tmp_path / "app_a.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "app_a = FastAPI()\n"
        "def get_current_user(): return {'id': 1}\n"
        "@app_a.get('/a1', dependencies=[Depends(get_current_user)])\n"
        "def a1(): return 1\n"
        "@app_a.get('/a2', dependencies=[Depends(get_current_user)])\n"
        "def a2(): return 2\n"
        "@app_a.get('/a3', dependencies=[Depends(get_current_user)])\n"
        "def a3(): return 3\n"
        "@app_a.options('/cors')\n"
        "def preflight(): return {}\n"
        "@app_a.post('/open_a')\n"
        "def open_a(x: str): return x\n",
        encoding="utf-8",
    )
    (tmp_path / "app_b.py").write_text(
        "from fastapi import FastAPI\n"
        "app_b = FastAPI()\n"
        "@app_b.get('/b1')\n"
        "def b1(): return 1\n"
        "@app_b.get('/b2')\n"
        "def b2(): return 2\n"
        "@app_b.get('/b3')\n"
        "def b3(): return 3\n",
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_py(tmp_path) if f.rule == "py-route-without-login"]
    assert [(f.sink.file, f.sink.line) for f in findings] == [("app_a.py", 12)]


def test_per_app_middleware_only_shields_its_own_app(tmp_path):
    (tmp_path / "apps.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "app_a = FastAPI()\n"
        "app_b = FastAPI()\n"
        "app_a.add_middleware(AuthMiddleware)\n"
        "def get_current_user(): return {'id': 1}\n"
        "@app_a.get('/a1', dependencies=[Depends(get_current_user)])\n"
        "def a1(): return 1\n"
        "@app_a.get('/a2', dependencies=[Depends(get_current_user)])\n"
        "def a2(): return 2\n"
        "@app_a.post('/a_open')\n"
        "def a_open(x: str): return x\n"
        "@app_b.get('/b1', dependencies=[Depends(get_current_user)])\n"
        "def b1(): return 1\n"
        "@app_b.get('/b2', dependencies=[Depends(get_current_user)])\n"
        "def b2(): return 2\n"
        "@app_b.post('/b_open')\n"
        "def b_open(x: str): return x\n",
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_py(tmp_path) if f.rule == "py-route-without-login"]
    assert [(f.sink.file, f.sink.line) for f in findings] == [("apps.py", 16)]


def test_starlette_route_list_and_flask_self_app(tmp_path):
    (tmp_path / "st_app.py").write_text(
        "import os\n"
        "from starlette.authentication import requires\n"
        "from starlette.applications import Starlette\n"
        "from starlette.routing import Route\n"
        "from starlette.responses import JSONResponse\n"
        "SECRET = os.getenv('WEBHOOK_SECRET', '')\n"
        "@requires('authenticated')\n"
        "async def check_a(request):\n"
        "    return JSONResponse({'ok': True})\n"
        "@requires('authenticated')\n"
        "async def check_b(request):\n"
        "    return JSONResponse({'ok': True})\n"
        "async def handle_webhook(request):\n"
        "    if SECRET:\n"
        "        if request.headers.get('Authorization') != SECRET:\n"
        "            return JSONResponse({}, status_code=401)\n"
        "    return JSONResponse({'ok': True})\n"
        "async def open_write(request):\n"
        "    data = await request.json()\n"
        "    return JSONResponse(data)\n"
        "routes = [\n"
        "    Route('/a', check_a, methods=['POST']),\n"
        "    Route('/b', check_b, methods=['POST']),\n"
        "    Route('/webhooks/nextcloud', handle_webhook, methods=['POST']),\n"
        "    Route('/items', open_write, methods=['POST']),\n"
        "]\n"
        "app = Starlette(routes=routes)\n",
        encoding="utf-8",
    )
    (tmp_path / "dash.py").write_text(
        "from flask import Flask, request\n"
        "from flask_login import login_required\n"
        "class DashboardAPI:\n"
        "    def __init__(self):\n"
        "        self._app = Flask(__name__)\n"
        "        @self._app.route('/a', methods=['POST'])\n"
        "        @login_required\n"
        "        def a(): return 'ok'\n"
        "        @self._app.route('/b', methods=['POST'])\n"
        "        @login_required\n"
        "        def b(): return 'ok'\n"
        "        @self._app.route('/admin/cfg', methods=['POST'])\n"
        "        @login_required\n"
        "        def admin_cfg(): return request.get_json()\n"
        "        @self._app.route('/save_memory', methods=['POST'])\n"
        "        def save_memory(): return request.get_json()\n",
        encoding="utf-8",
    )
    routes = authz.py_routes(tmp_path)
    assert any(r[0] == "st_app.py" and r[4] == "/webhooks/nextcloud" for r in routes)
    assert any(r[0] == "dash.py" and r[4] == "/save_memory" for r in routes)
    findings = authz.scan_py(tmp_path)
    rules_and_paths = {(f.rule, f.sink.file, f.sink.line) for f in findings}
    assert ("py-route-without-login", "st_app.py", 25) in rules_and_paths
    assert ("py-auth-skipped-when-secret-unset", "st_app.py", 14) in rules_and_paths
    assert ("py-route-without-login", "dash.py", 15) in rules_and_paths
    assert ("py-privileged-route-login-only", "dash.py", 12) in rules_and_paths


def test_idor_body_ids_join_tables_and_all_reads(tmp_path):
    (tmp_path / "models.py").write_text(
        "from sqlalchemy import Column, ForeignKey, Integer, String\n"
        "class User:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    email = Column(String)\n"
        "class Squad:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    name = Column(String)\n"
        "class SquadRoster:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    squad_id = Column(Integer, ForeignKey('Squad.id'))\n"
        "    account_id = Column(Integer, ForeignKey('User.id'))\n"
        "class SquadMemo:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    squad_id = Column(Integer, ForeignKey('Squad.id'))\n"
        "class Post:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    title = Column(String)\n"
        "class Comment:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    user_id = Column(Integer, ForeignKey('User.id'))\n"
        "    post_id = Column(Integer, ForeignKey('Post.id'))\n"
        "    body = Column(String)\n",
        encoding="utf-8",
    )
    (tmp_path / "views.py").write_text(
        "from flask import Flask, request\n"
        "from flask_login import current_user, login_required\n"
        "from models import SquadMemo, Post\n"
        "app = Flask(__name__)\n"
        "@app.route('/memos')\n"
        "@login_required\n"
        "def list_memos():\n"
        "    squad_id = request.args.get('squad_id')\n"
        "    return SquadMemo.query.filter_by(squad_id=squad_id).all()\n"
        "@app.route('/fallback')\n"
        "@login_required\n"
        "def fallback_owner():\n"
        "    owner = request.args.get('owner') or current_user.id\n"
        "    return SquadMemo.query.filter_by(owner_id=owner).all()\n"
        "@app.route('/posts')\n"
        "@login_required\n"
        "def list_posts():\n"
        "    post_id = request.get_json()['post_id']\n"
        "    return Post.query.filter_by(id=post_id).all()\n"
        "@app.route('/safe')\n"
        "@login_required\n"
        "def safe_memos():\n"
        "    squad_id = request.args.get('squad_id')\n"
        "    return SquadMemo.query.filter_by(squad_id=squad_id, owner_id=current_user.id).all()\n",
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "from pydantic import BaseModel\n"
        "from models import SquadMemo\n"
        "app = FastAPI()\n"
        "def get_current_user(): return {'id': 1}\n"
        "class Req(BaseModel):\n"
        "    squad_id: int\n"
        "@app.post('/memo')\n"
        "def get_memo(body: Req, user=Depends(get_current_user)):\n"
        "    return db.get(SquadMemo, body.squad_id)\n",
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_py(tmp_path) if f.rule == "py-object-without-owner-check"]
    got = {(f.sink.file, f.sink.line) for f in findings}
    assert ("views.py", 9) in got
    assert ("views.py", 14) in got
    assert ("api.py", 10) in got
    # Public Post must NOT become owned via Comment; owner-scoped query stays clean.
    assert ("views.py", 19) not in got
    assert ("views.py", 24) not in got


def test_thermos_authz_and_idor_edge_cases(tmp_path):
    # 1. Shared router mounted with login on app_a and open on app_b; SessionMiddleware /
    #    AuthenticationMiddleware do not suppress open routes; Starlette variable middleware,
    #    @requires("admin"), Mount prefix, aliased endpoint, and two self._app classes.
    (tmp_path / "shared_r.py").write_text(
        "from fastapi import APIRouter\n"
        "r = APIRouter()\n"
        "@r.post('/shared')\n"
        "def shared(x: str): return x\n",
        encoding="utf-8",
    )
    (tmp_path / "two_apps.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "from shared_r import r\n"
        "def get_current_user(): return {'id': 1}\n"
        "app_a = FastAPI()\n"
        "app_a.include_router(r, dependencies=[Depends(get_current_user)])\n"
        "app_b = FastAPI()\n"
        "@app_b.get('/b1', dependencies=[Depends(get_current_user)])\n"
        "def b1(): return 1\n"
        "@app_b.get('/b2', dependencies=[Depends(get_current_user)])\n"
        "def b2(): return 2\n"
        "app_b.include_router(r)\n",
        encoding="utf-8",
    )
    (tmp_path / "st_mw.py").write_text(
        "from starlette.applications import Starlette\n"
        "from starlette.authentication import requires\n"
        "from starlette.middleware import Middleware\n"
        "from starlette.middleware.sessions import SessionMiddleware\n"
        "from starlette.responses import JSONResponse\n"
        "from starlette.routing import Mount, Route\n"
        "from st_handlers import secret_fn as aliased_fn\n"
        "@requires('authenticated')\n"
        "async def a1(request): return JSONResponse({})\n"
        "@requires(['authenticated', 'admin'])\n"
        "async def a2(request): return JSONResponse({})\n"
        "async def open_ep(request): return JSONResponse(await request.json())\n"
        "mw = [Middleware(SessionMiddleware, secret_key='k')]\n"
        "app = Starlette(middleware=mw, routes=[\n"
        "    Route('/a1', a1, methods=['POST']),\n"
        "    Route('/a2', a2, methods=['POST']),\n"
        "    Mount('/api', routes=[Route('/open', open_ep, methods=['POST'])]),\n"
        "    Route('/alias', aliased_fn, methods=['POST']),\n"
        "])\n",
        encoding="utf-8",
    )
    (tmp_path / "st_handlers.py").write_text(
        "from starlette.responses import JSONResponse\n"
        "async def secret_fn(request): return JSONResponse(await request.json())\n",
        encoding="utf-8",
    )
    (tmp_path / "two_flask.py").write_text(
        "from flask import Flask, Blueprint\n"
        "bp = Blueprint('bp', __name__)\n"
        "@bp.route('/item')\n"
        "def item(): return 'x'\n"
        "class AppA:\n"
        "    def __init__(self):\n"
        "        self._app = Flask(__name__)\n"
        "        @self._app.before_request\n"
        "        def guard(): pass\n"
        "        self._app.register_blueprint(bp, url_prefix='/a')\n"
        "class AppB:\n"
        "    def __init__(self):\n"
        "        self._app = Flask(__name__)\n"
        "        @self._app.route('/b')\n"
        "        def b(): return 'b'\n",
        encoding="utf-8",
    )
    # 2. IDOR: current_user() call check, inline body ID + fallbacks, reassigned body_vars,
    #    Bookmark must NOT mark Article owned.
    (tmp_path / "idor_models.py").write_text(
        "from sqlalchemy import Column, DateTime, ForeignKey, Integer, String\n"
        "class Article:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    title = Column(String)\n"
        "class Bookmark:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    user_id = Column(Integer, ForeignKey('users.id'))\n"
        "    article_id = Column(Integer, ForeignKey('Article.id'))\n"
        "    created_at = Column(DateTime)\n"
        "class Note:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    owner_id = Column(Integer)\n",
        encoding="utf-8",
    )
    (tmp_path / "idor_views.py").write_text(
        "from flask import Flask, request\n"
        "from flask_login import current_user, login_required\n"
        "from idor_models import Article, Note\n"
        "app = Flask(__name__)\n"
        "@app.route('/scoped')\n"
        "@login_required\n"
        "def scoped():\n"
        "    nid = request.args.get('note_id')\n"
        "    return Note.query.filter_by(id=nid, owner_id=auth.current_user().id).all()\n"
        "@app.route('/inline')\n"
        "@login_required\n"
        "def inline():\n"
        "    return Note.query.filter_by(owner_id=request.args.get('owner')).all()\n"
        "@app.route('/get_fb')\n"
        "@login_required\n"
        "def get_fb():\n"
        "    return Note.query.filter_by(owner_id=request.args.get('owner', current_user.id)).all()\n"
        "@app.route('/reassigned')\n"
        "@login_required\n"
        "def reassigned():\n"
        "    data = request.get_json()\n"
        "    data = {'note_id': 1}\n"
        "    return Note.query.filter_by(id=data['note_id']).first()\n"
        "@app.route('/article')\n"
        "@login_required\n"
        "def read_article():\n"
        "    aid = request.args.get('article_id')\n"
        "    return Article.query.filter_by(id=aid).first()\n",
        encoding="utf-8",
    )
    findings = authz.scan_py(tmp_path)
    open_hits = {(f.sink.file, f.sink.line) for f in findings if f.rule == "py-route-without-login"}
    assert ("shared_r.py", 3) in open_hits
    assert ("st_mw.py", 17) in open_hits
    assert ("st_mw.py", 18) in open_hits
    assert ("st_mw.py", 16) not in open_hits  # @requires(['authenticated', 'admin'])

    idor_hits = {
        (f.sink.file, f.sink.line) for f in findings if f.rule == "py-object-without-owner-check"
    }
    assert ("idor_views.py", 13) in idor_hits
    assert ("idor_views.py", 17) in idor_hits
    assert ("idor_views.py", 9) not in idor_hits  # auth.current_user().id scopes
    assert ("idor_views.py", 23) not in idor_hits  # data reassigned
    assert ("idor_views.py", 28) not in idor_hits  # Article not owned via Bookmark

    routes = authz.py_routes(tmp_path)
    assert any(r[0] == "st_mw.py" and r[4] == "/api/open" for r in routes)
    assert any(r[0] == "two_flask.py" and r[4] == "/a/item" for r in routes)
    repo = authz._py_repo(tmp_path)
    assert repo.routers[("two_flask.py", "AppA.self._app")].deps
    assert not repo.routers[("two_flask.py", "AppB.self._app")].deps


def test_collection_without_owner_filter_fastapi_flask_and_sql(tmp_path):
    (tmp_path / "models.py").write_text(
        "from sqlalchemy import Column, Integer, String\n"
        "class Experiment:\n"
        "    __tablename__ = 'experiments'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    owner_id = Column(Integer)\n"
        "    tag = Column(String)\n"
        "class Article:\n"
        "    __tablename__ = 'articles'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    title = Column(String)\n",
        encoding="utf-8",
    )
    (tmp_path / "repo.py").write_text(
        "from models import Experiment\n"
        "def list_experiments(db, tag):\n"
        "    return db.query(Experiment).filter_by(tag=tag).all()\n",
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "from sqlalchemy import select\n"
        "from models import Article, Experiment\n"
        "import repo\n"
        "app = FastAPI()\n"
        "def get_current_user(): return {'id': 1}\n"
        "def require_admin(user=Depends(get_current_user)):\n"
        "    if user['role'] != 'admin': raise Exception('denied')\n"
        "    return user\n"
        "@app.get('/exp')\n"
        "def list_by_tag(tag: str, db=None, user=Depends(get_current_user)):\n"
        "    return db.query(Experiment).filter_by(tag=tag).all()\n"
        "@app.get('/exp-select')\n"
        "def list_by_select(tag: str, db=None, user=Depends(get_current_user)):\n"
        "    stmt = select(Experiment).where(Experiment.tag == tag)\n"
        "    return db.scalars(stmt).all()\n"
        "@app.get('/exp-repo')\n"
        "def list_via_repo(tag: str, db=None, user=Depends(get_current_user)):\n"
        "    return repo.list_experiments(db, tag)\n"
        "@app.get('/exp-scoped')\n"
        "def list_scoped(tag: str, db=None, user=Depends(get_current_user)):\n"
        "    stmt = select(Experiment).where(Experiment.tag == tag)\n"
        "    stmt = stmt.where(Experiment.owner_id == user.id)\n"
        "    return db.scalars(stmt).all()\n"
        "@app.get('/exp-cond-scoped')\n"
        "def list_cond_scoped(only_mine: bool, db=None, user=Depends(get_current_user)):\n"
        "    stmt = select(Experiment)\n"
        "    if only_mine:\n"
        "        stmt = stmt.where(Experiment.owner_id == user.id)\n"
        "    return db.scalars(stmt).all()\n"
        "@app.get('/exp-admin')\n"
        "def list_admin(tag: str, db=None, admin=Depends(require_admin)):\n"
        "    return db.query(Experiment).filter_by(tag=tag).all()\n"
        "@app.get('/exp-public')\n"
        "def list_public(tag: str, db=None):\n"
        "    return db.query(Experiment).filter_by(tag=tag).all()\n"
        "@app.get('/articles')\n"
        "def list_articles(db=None, user=Depends(get_current_user)):\n"
        "    return db.query(Article).all()\n"
        "@app.get('/exp-comp-safe')\n"
        "def list_comp_safe(db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    return [r for r in rows if r.owner_id == user.id]\n"
        "@app.get('/exp-loop-safe')\n"
        "def list_loop_safe(db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    out = []\n"
        "    for r in rows:\n"
        "        if r.owner_id == user.id:\n"
        "            out.append(r)\n"
        "    return out\n"
        "@app.get('/exp-count-only')\n"
        "def list_count_only(db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    return {'count': len(rows)}\n"
        "@app.get('/exp-idor-dedup/{experiment_id}')\n"
        "def idor_dedup(experiment_id: int, db=None, user=Depends(get_current_user)):\n"
        "    return db.query(Experiment).filter_by(id=experiment_id).all()\n",
        encoding="utf-8",
    )
    (tmp_path / "flask_sql.py").write_text(
        "from flask import Flask, request\n"
        "from flask_login import current_user, login_required\n"
        "from models import Experiment\n"
        "app = Flask(__name__)\n"
        "SCHEMA = 'CREATE TABLE experiments (id INT, owner_id INT, tag TEXT, is_public INT); CREATE TABLE articles (id INT, title TEXT);'\n"
        "@app.route('/flask-exp')\n"
        "@login_required\n"
        "def flask_list():\n"
        "    tag = request.args.get('tag')\n"
        "    return Experiment.query.filter_by(tag=tag).all()\n"
        "@app.route('/sql-chain')\n"
        "@login_required\n"
        "def sql_chain(conn):\n"
        "    return conn.execute('SELECT * FROM experiments WHERE tag = ?', ('a',)).fetchall()\n"
        "@app.route('/sql-cursor')\n"
        "@login_required\n"
        "def sql_cursor(cur):\n"
        "    sql = 'SELECT * FROM experiments WHERE tag = ?'\n"
        "    cur.execute(sql, ('a',))\n"
        "    return cur.fetchall()\n"
        "@app.route('/sql-safe')\n"
        "@login_required\n"
        "def sql_safe(conn):\n"
        "    return conn.execute('SELECT * FROM experiments WHERE owner_id = ?', (current_user.id,)).fetchall()\n"
        "@app.route('/sql-public')\n"
        "@login_required\n"
        "def sql_public(conn):\n"
        "    return conn.execute('SELECT * FROM experiments WHERE is_public = 1').fetchall()\n"
        "@app.route('/sql-agg')\n"
        "@login_required\n"
        "def sql_agg(conn):\n"
        "    return conn.execute('SELECT COUNT(*) FROM experiments').fetchall()\n"
        "@app.route('/sql-articles')\n"
        "@login_required\n"
        "def sql_articles(conn):\n"
        "    return conn.execute('SELECT * FROM articles').fetchall()\n",
        encoding="utf-8",
    )
    findings = authz.scan_py(tmp_path)
    coll = {(f.sink.file, f.sink.line) for f in findings if f.rule == authz.COLLECTION_RULE}
    idor = {(f.sink.file, f.sink.line) for f in findings if f.rule == authz.IDOR_RULE}
    # Expected collection findings:
    assert ("api.py", 12) in coll  # list_by_tag
    assert ("api.py", 16) in coll  # list_by_select
    assert ("repo.py", 3) in coll  # list_via_repo
    assert ("api.py", 30) in coll  # list_cond_scoped (not always scoped)
    assert ("flask_sql.py", 10) in coll  # flask_list
    assert ("flask_sql.py", 14) in coll  # sql_chain
    assert ("flask_sql.py", 20) in coll  # sql_cursor
    # Expected clean cases:
    assert ("api.py", 24) not in coll  # list_scoped
    assert ("api.py", 33) not in coll  # list_admin
    assert ("api.py", 36) not in coll  # list_public
    assert ("api.py", 39) not in coll  # list_articles
    assert ("api.py", 42) not in coll  # list_comp_safe
    assert ("api.py", 46) not in coll  # list_loop_safe
    assert ("api.py", 54) not in coll  # list_count_only
    # IDOR dedup: reported under IDOR_RULE, not duplicated under COLLECTION_RULE
    assert ("api.py", 58) in idor
    assert ("api.py", 58) not in coll
    # Raw SQL clean cases:
    assert ("flask_sql.py", 24) not in coll  # sql_safe
    assert ("flask_sql.py", 28) not in coll  # sql_public
    assert ("flask_sql.py", 32) not in coll  # sql_agg
    assert ("flask_sql.py", 36) not in coll  # sql_articles
    # Metadata check:
    sample = next(f for f in findings if f.rule == authz.COLLECTION_RULE)
    assert sample.cwe == "CWE-862"
    assert sample.evidence_tier == EvidenceTier.pattern_only
    assert sample.severity == Severity.medium


def test_collection_without_owner_filter_django_fn_and_class_views(tmp_path):
    views = """from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.views.generic import ListView
from rest_framework import generics, permissions
from notes.models import Note

@login_required
def list_notes(request):
    tag = request.GET.get("tag")
    return Note.objects.filter(tag=tag)

@login_required
def list_my_notes(request):
    return Note.objects.filter(owner=request.user)

class OpenNoteList(LoginRequiredMixin, ListView):
    model = Note

class AdminNoteList(LoginRequiredMixin, PermissionRequiredMixin, ListView):
    model = Note
    permission_required = "notes.view_all"

class ScopedNoteList(LoginRequiredMixin, ListView):
    model = Note
    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)

class OpenApiList(generics.ListAPIView):
    queryset = Note.objects.all()
    permission_classes = [permissions.IsAuthenticated]

class DefaultApiList(generics.ListCreateAPIView):
    queryset = Note.objects.all()

class ScopedApiList(generics.ListAPIView):
    queryset = Note.objects.all()
    permission_classes = [permissions.IsAuthenticated]
    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)
"""
    urls = """from django.urls import path
from notes import views
urlpatterns = [
    path("notes/", views.list_notes),
    path("notes/mine/", views.list_my_notes),
]
"""
    root = _django_app(tmp_path, views=views, urls=urls)
    (root / "notes" / "settings.py").write_text(DRF_SETTINGS)
    findings = authz.scan_py(root)
    coll = {(f.sink.file, f.sink.line) for f in findings if f.rule == authz.COLLECTION_RULE}
    assert ("notes/views.py", 10) in coll  # list_notes
    assert ("notes/views.py", 17) in coll  # OpenNoteList
    assert ("notes/views.py", 29) in coll  # OpenApiList
    assert ("notes/views.py", 33) in coll  # DefaultApiList (DRF default login)
    assert ("notes/views.py", 14) not in coll  # list_my_notes
    assert ("notes/views.py", 20) not in coll  # AdminNoteList
    assert ("notes/views.py", 24) not in coll  # ScopedNoteList
    assert ("notes/views.py", 36) not in coll  # ScopedApiList


def test_collection_thermos_15_regressions(tmp_path):
    (tmp_path / "models.py").write_text(
        "from sqlalchemy import Column, Integer, String\n"
        "class Experiment:\n"
        "    __tablename__ = 'experiments'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    owner_id = Column(Integer)\n"
        "    tag = Column(String)\n",
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "import sqlalchemy as sa\n"
        "from fastapi import FastAPI, Depends, HTTPException\n"
        "from fastapi.responses import JSONResponse\n"
        "from sqlalchemy import select\n"
        "from models import Experiment\n"
        "app = FastAPI()\n"
        "SCHEMA = 'CREATE TABLE experiments (id INT, owner_id INT, tag TEXT); CREATE TABLE articles (id INT);'\n"
        "def get_current_user(): return {'id': 1}\n"
        "def get_user_id(u): return u['id']\n"
        "@app.get('/if-filter')\n"
        "def if_filter(cond: bool, db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    if cond:\n"
        "        rows = [r for r in rows if r.owner_id == user.id]\n"
        "    return rows\n"
        "@app.get('/if-else-branch')\n"
        "def if_else_branch(cond: bool, db=None, user=Depends(get_current_user)):\n"
        "    if cond:\n"
        "        rows = db.query(Experiment).all()\n"
        "    else:\n"
        "        rows = db.query(Experiment).filter_by(owner_id=user.id).all()\n"
        "    return rows\n"
        "@app.get('/try-filter')\n"
        "def try_filter(db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    try:\n"
        "        rows = [r for r in rows if r.owner_id == user.id]\n"
        "    except Exception:\n"
        "        pass\n"
        "    return rows\n"
        "@app.get('/match-filter')\n"
        "def match_filter(mode: str, db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    match mode:\n"
        "        case 'mine':\n"
        "            rows = [r for r in rows if r.owner_id == user.id]\n"
        "        case _:\n"
        "            pass\n"
        "    return rows\n"
        "@app.get('/wrapped-json')\n"
        "def wrapped_json(tag: str, db=None, user=Depends(get_current_user)):\n"
        "    return JSONResponse(db.query(Experiment).filter_by(tag=tag).all())\n"
        "@app.get('/dict-comp-safe')\n"
        "def dict_comp_safe(db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    return {'items': [r for r in rows if r.owner_id == user.id]}\n"
        "@app.get('/principal-reassign')\n"
        "def principal_reassign(tag: str, db=None, user=Depends(get_current_user)):\n"
        "    owner = user.id\n"
        "    owner = tag\n"
        "    return db.query(Experiment).filter_by(owner_id=owner).all()\n"
        "@app.get('/principal-helper-safe')\n"
        "def principal_helper_safe(db=None, user=Depends(get_current_user)):\n"
        "    uid = get_user_id(user)\n"
        "    return db.query(Experiment).filter_by(owner_id=uid).all()\n"
        "@app.get('/or-comp-bypass')\n"
        "def or_comp_bypass(db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    return [r for r in rows if r.is_active or r.owner_id == user.id]\n"
        "@app.get('/loop-else-bypass')\n"
        "def loop_else_bypass(db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    out = []\n"
        "    for r in rows:\n"
        "        if r.owner_id == user.id:\n"
        "            pass\n"
        "        else:\n"
        "            out.append(r)\n"
        "    return out\n"
        "@app.get('/loop-unrelated-append')\n"
        "def loop_unrelated_append(db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    audit = []\n"
        "    for r in rows:\n"
        "        audit.append('read')\n"
        "    return audit\n"
        "@app.get('/truthy-guard')\n"
        "def truthy_guard(db=None, user=Depends(get_current_user)):\n"
        "    rows = db.query(Experiment).all()\n"
        "    if user and rows:\n"
        "        return rows\n"
        "    return []\n"
        "@app.get('/multi-assign')\n"
        "def multi_assign(db=None, user=Depends(get_current_user)):\n"
        "    a = b = db.query(Experiment).all()\n"
        "    return a\n"
        "@app.get('/sql-augassign-safe')\n"
        "def sql_augassign_safe(conn, user=Depends(get_current_user)):\n"
        "    sql = 'SELECT * FROM experiments'\n"
        "    sql += ' WHERE is_public = 1'\n"
        "    return conn.execute(sql).fetchall()\n"
        "@app.get('/cur-reassign-safe')\n"
        "def cur_reassign_safe(cur, user=Depends(get_current_user)):\n"
        "    cur.execute('SELECT * FROM experiments')\n"
        "    cur = safe_cur()\n"
        "    return cur.fetchall()\n"
        "@app.get('/sa-select-and-list')\n"
        "def sa_select_and_list(tag: str, db=None, user=Depends(get_current_user)):\n"
        "    stmt = sa.select(Experiment).where(Experiment.tag == tag)\n"
        "    res = db.execute(stmt).scalars()\n"
        "    return res.all()\n"
        "@app.get('/exec-select-fetchall')\n"
        "def exec_select_fetchall(db=None, user=Depends(get_current_user)):\n"
        "    return db.execute(select(Experiment)).fetchall()\n"
        "@app.get('/list-query')\n"
        "def list_query(db=None, user=Depends(get_current_user)):\n"
        "    return list(db.query(Experiment))\n"
        "@app.get('/idor-select-no-double/{experiment_id}')\n"
        "def idor_select_no_double(experiment_id: int, db=None, user=Depends(get_current_user)):\n"
        "    stmt = select(Experiment).where(Experiment.id == experiment_id)\n"
        "    return db.scalars(stmt).all()\n",
        encoding="utf-8",
    )
    (tmp_path / "views.py").write_text(
        "from django.contrib.auth.decorators import login_required\n"
        "from django.urls import path\n"
        "from models import Experiment\n"
        "@login_required\n"
        "def dj_tag(request):\n"
        "    return Experiment.objects.filter(tag=request.GET.get('tag'))\n"
        "@login_required\n"
        "def dj_all_then_scope(request):\n"
        "    qs = Experiment.objects.all()\n"
        "    qs = qs.filter(owner_id=request.user.id)\n"
        "    return qs\n"
        "urlpatterns = [\n"
        "    path('t/', dj_tag),\n"
        "    path('s/', dj_all_then_scope),\n"
        "]\n",
        encoding="utf-8",
    )
    findings = authz.scan_py(tmp_path)
    coll = {(f.sink.file, f.sink.line) for f in findings if f.rule == authz.COLLECTION_RULE}
    idor = {(f.sink.file, f.sink.line) for f in findings if f.rule == authz.IDOR_RULE}
    # Expected FN fixes (must be reported):
    assert ("api.py", 12) in coll  # if-filter
    assert ("api.py", 19) in coll  # if-else-branch
    assert ("api.py", 25) in coll  # try-filter
    assert ("api.py", 33) in coll  # match-filter
    assert ("api.py", 42) in coll  # wrapped-json
    assert ("api.py", 51) in coll  # principal-reassign
    assert ("api.py", 58) in coll  # or-comp-bypass
    assert ("api.py", 62) in coll  # loop-else-bypass
    assert ("api.py", 79) in coll  # truthy-guard
    assert ("api.py", 85) in coll  # multi-assign
    assert ("api.py", 101) in coll  # sa-select-and-list
    assert ("api.py", 104) in coll  # exec-select-fetchall
    assert ("api.py", 107) in coll  # list-query
    assert ("views.py", 6) in coll  # Django request.GET not principal
    # Expected FP fixes (must stay clean):
    assert ("api.py", 45) not in coll  # dict-comp-safe
    assert ("api.py", 54) not in coll  # principal-helper-safe
    assert ("api.py", 72) not in coll  # loop-unrelated-append
    assert ("api.py", 91) not in coll  # sql-augassign-safe
    assert ("api.py", 96) not in coll  # cur-reassign-safe
    assert ("views.py", 9) not in coll  # dj_all_then_scope
    # IDOR/collection dedup on multi-line select():
    assert ("api.py", 110) in idor
    assert ("api.py", 111) not in coll


def test_ts_route_without_login_and_middleware_order(tmp_path):
    (tmp_path / "app.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        'app.get("/health", (req, res) => res.send("ok"));\n'
        'app.get("/login", (req, res) => res.send("login"));\n'
        'app.get("/open-before", (req, res) => res.json({ a: 1 }));\n'
        'app.get("/p1", requireAuth, (req, res) => res.json({ a: 1 }));\n'
        'app.get("/p2", requireAuth, (req, res) => res.json({ a: 2 }));\n'
        'app.use("/sub", requireAuth);\n'
        'app.get("/sub/item", (req, res) => res.json({ a: 3 }));\n',
        encoding="utf-8",
    )
    (tmp_path / "global_auth.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        "app.use(requireAuth);\n"
        'app.get("/a", (req, res) => res.send("a"));\n'
        'app.get("/b", (req, res) => res.send("b"));\n'
        'app.get("/c", (req, res) => res.send("c"));\n',
        encoding="utf-8",
    )
    (tmp_path / "mostly_public.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        'app.get("/p1", requireAuth, (req, res) => res.send("1"));\n'
        'app.get("/o1", (req, res) => res.send("1"));\n'
        'app.get("/o2", (req, res) => res.send("2"));\n'
        'app.get("/o3", (req, res) => res.send("3"));\n',
        encoding="utf-8",
    )
    (tmp_path / "mounted.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "const router = express.Router();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        'router.get("/secret", (req, res) => res.send("s"));\n'
        'app.use("/api", requireAuth, router);\n'
        'app.get("/a", requireAuth, (req, res) => res.send("a"));\n'
        'app.get("/b", requireAuth, (req, res) => res.send("b"));\n'
        'app.get("/open", (req, res) => res.send("open"));\n',
        encoding="utf-8",
    )
    (tmp_path / "hono_app.ts").write_text(
        'import { Hono } from "hono";\n'
        "const hono = new Hono();\n"
        "const authMw = async (c: any, next: any) => await next();\n"
        'hono.use("/admin/*", authMw);\n'
        'hono.get("/admin/a", (c) => c.text("a"));\n'
        'hono.get("/admin/b", (c) => c.text("b"));\n'
        'hono.get("/data", (c) => c.text("open"));\n',
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_ts(tmp_path) if f.rule == authz.TS_AUTHN_RULE]
    got = {(f.sink.file, f.sink.line) for f in findings}
    assert got == {
        ("app.ts", 6),
        ("mounted.ts", 9),
        ("hono_app.ts", 7),
    }


def test_ts_privileged_route_login_only(tmp_path):
    (tmp_path / "routes.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        "function requireAdmin(req: any, res: any, next: any) { next(); }\n"
        'app.delete("/admin/users/:id", requireAuth, (req, res) => {\n'
        "  const id = req.params.id;\n"
        "  res.json({ deleted: id });\n"
        "});\n"
        'app.delete("/admin/safe/:id", requireAuth, requireAdmin, (req, res) => {\n'
        "  res.json({ deleted: req.params.id });\n"
        "});\n"
        'app.post("/admin/checked", requireAuth, (req: any, res: any) => {\n'
        '  if (req.user.role !== "admin") return res.status(403).end();\n'
        "  res.json(req.body);\n"
        "});\n",
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_ts(tmp_path) if f.rule == authz.TS_PRIV_RULE]
    assert [(f.sink.file, f.sink.line) for f in findings] == [("routes.ts", 5)]


def test_ts_auth_skipped_when_secret_unset(tmp_path):
    (tmp_path / "mw.ts").write_text(
        'const API_KEY = process.env.API_KEY || "";\n'
        'const SAFE_KEY = process.env.SAFE_KEY || "non-empty";\n'
        "export function checkOpen(req: any, res: any, next: any) {\n"
        "  if (!API_KEY) return next();\n"
        '  if (req.headers["x-api-key"] !== API_KEY) return res.status(401).end();\n'
        "  next();\n"
        "}\n"
        "export function checkIfBlock(req: any, res: any, next: any) {\n"
        "  if (API_KEY) {\n"
        '    if (req.headers["x-api-key"] !== API_KEY) return res.status(401).end();\n'
        "  }\n"
        "  next();\n"
        "}\n"
        "export function checkClosed(req: any, res: any, next: any) {\n"
        '  if (!API_KEY) return res.status(500).end("misconfigured");\n'
        '  if (req.headers["x-api-key"] !== API_KEY) return res.status(401).end();\n'
        "  next();\n"
        "}\n"
        "export function checkDefault(req: any, res: any, next: any) {\n"
        "  if (!SAFE_KEY) return next();\n"
        '  if (req.headers["x-api-key"] !== SAFE_KEY) return res.status(401).end();\n'
        "  next();\n"
        "}\n",
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_ts(tmp_path) if f.rule == authz.TS_UNSET_RULE]
    assert sorted((f.sink.file, f.sink.line) for f in findings) == [
        ("mw.ts", 4),
        ("mw.ts", 9),
    ]


def test_ts_mcp_http_without_auth(tmp_path):
    (tmp_path / "open_mcp.ts").write_text(
        'import express from "express";\n'
        'import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n'
        "const app = express();\n"
        "const transport = new StreamableHTTPServerTransport({});\n"
        'app.listen(3000, "0.0.0.0");\n',
        encoding="utf-8",
    )
    (tmp_path / "loopback_mcp.ts").write_text(
        'import express from "express";\n'
        'import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n'
        "const app = express();\n"
        "const transport = new StreamableHTTPServerTransport({});\n"
        'app.listen(3000, "127.0.0.1");\n',
        encoding="utf-8",
    )
    (tmp_path / "authed_mcp.ts").write_text(
        'import express from "express";\n'
        'import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        "app.use(requireAuth);\n"
        "const transport = new StreamableHTTPServerTransport({});\n"
        'app.listen(3000, "0.0.0.0");\n',
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_ts(tmp_path) if f.rule == authz.TS_MCP_HTTP_RULE]
    assert [(f.sink.file, f.sink.line) for f in findings] == [("open_mcp.ts", 5)]


def test_ts_authz_round_19_regressions(tmp_path):
    # Cross-file helper name collision: check() in file_a must not suppress file_b.
    (tmp_path / "file_a.ts").write_text(
        "export function check(req: any) { return Boolean(req.headers.authorization); }\n",
        encoding="utf-8",
    )
    (tmp_path / "file_b.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        "function check(req: any, res: any, next: any) { next(); }\n"
        'app.get("/p1", requireAuth, (req, res) => res.send("1"));\n'
        'app.get("/p2", requireAuth, (req, res) => res.send("2"));\n'
        'app.get("/open", check, (req, res) => res.send("open"));\n',
        encoding="utf-8",
    )
    # app.use(requireAuth) after routes must not suppress routes registered before it;
    # session()/logAccess must not count as auth.
    (tmp_path / "order_and_noise.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        "function session(opts: any) { return (req: any, res: any, next: any) => next(); }\n"
        "function logAccess(req: any, res: any, next: any) { next(); }\n"
        "app.use(session({}));\n"
        'app.get("/before", logAccess, (req, res) => res.send("b"));\n'
        'app.get("/p1", requireAuth, (req, res) => res.send("1"));\n'
        'app.get("/p2", requireAuth, (req, res) => res.send("2"));\n'
        "app.use(requireAuth);\n",
        encoding="utf-8",
    )
    # Named handler in ts-privileged-route-login-only + non-denying role check.
    (tmp_path / "priv.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        "function deleteUser(req: any, res: any) { res.json({ id: req.params.id }); }\n"
        'app.delete("/admin/users/:id", requireAuth, deleteUser);\n'
        'app.post("/admin/log", requireAuth, (req: any, res: any) => {\n'
        '  if (req.user.role === "admin") console.log("admin");\n'
        "  res.json(req.body);\n"
        "});\n",
        encoding="utf-8",
    )
    # Unset gates: shadowed param/local must NOT fire; chained env, nested try/if,
    # Hono await next() + c.text(..., 401), Fastify reply.code(401) MUST fire.
    (tmp_path / "unset.ts").write_text(
        'const API_KEY = process.env.API_KEY || "";\n'
        "const CHAIN_KEY = process.env.A || process.env.B;\n"
        "export function shadowedParam(API_KEY: string, req: any, res: any, next: any) {\n"
        "  if (!API_KEY) return next();\n"
        '  if (req.headers["x-api-key"] !== API_KEY) return res.status(401).end();\n'
        "  next();\n"
        "}\n"
        "export function shadowedLocal(req: any, res: any, next: any) {\n"
        '  const API_KEY = "configured";\n'
        "  if (!API_KEY) return next();\n"
        '  if (req.headers["x-api-key"] !== API_KEY) return res.status(401).end();\n'
        "  next();\n"
        "}\n"
        "export function chainedEnv(req: any, res: any, next: any) {\n"
        "  if (!CHAIN_KEY) return next();\n"
        '  if (req.headers["x-api-key"] !== CHAIN_KEY) return res.status(401).end();\n'
        "  next();\n"
        "}\n"
        "export function nestedTry(req: any, res: any, next: any) {\n"
        "  try {\n"
        "    if (!API_KEY) return next();\n"
        '    if (req.headers["x-api-key"] !== API_KEY) return res.status(401).end();\n'
        "  } catch (e) {}\n"
        "  next();\n"
        "}\n"
        "export async function honoMw(c: any, next: any) {\n"
        "  if (!API_KEY) { await next(); return; }\n"
        '  if (c.req.header("x-api-key") !== API_KEY) return c.text("no", 401);\n'
        "  await next();\n"
        "}\n"
        "export async function fastifyMw(req: any, reply: any) {\n"
        "  if (!API_KEY) return true;\n"
        '  if (req.headers["x-api-key"] !== API_KEY) return reply.code(401).send("no");\n'
        "}\n",
        encoding="utf-8",
    )
    # MCP HTTP: sessionIdGenerator + unrelated string literal + 1-arg app.listen(3000) +
    # const HOST = "0.0.0.0" + Fastify host object; non-HTTP pgClient.listen() must NOT fire.
    (tmp_path / "mcp_no_host.ts").write_text(
        'import express from "express";\n'
        'import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n'
        "const app = express();\n"
        'const label = "secret sauce";\n'
        "const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => label });\n"
        "void transport;\n"
        "app.listen(3000);\n",
        encoding="utf-8",
    )
    (tmp_path / "mcp_const_host.ts").write_text(
        'import Fastify from "fastify";\n'
        'import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n'
        'const HOST = "0.0.0.0";\n'
        "const app = Fastify();\n"
        "const transport = new StreamableHTTPServerTransport({});\n"
        "void transport;\n"
        "app.listen({ port: 3000, host: HOST });\n",
        encoding="utf-8",
    )
    (tmp_path / "mcp_pg_listen.ts").write_text(
        'import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n'
        "declare const pgClient: { listen: (port: number, host: string) => void };\n"
        "void StreamableHTTPServerTransport;\n"
        'pgClient.listen(5432, "0.0.0.0");\n',
        encoding="utf-8",
    )
    findings = authz.scan_ts(tmp_path)
    authn = {(f.sink.file, f.sink.line) for f in findings if f.rule == authz.TS_AUTHN_RULE}
    priv = {(f.sink.file, f.sink.line) for f in findings if f.rule == authz.TS_PRIV_RULE}
    unset = {(f.sink.file, f.sink.line) for f in findings if f.rule == authz.TS_UNSET_RULE}
    mcp = {(f.sink.file, f.sink.line) for f in findings if f.rule == authz.TS_MCP_HTTP_RULE}
    assert ("file_b.ts", 7) in authn
    assert ("order_and_noise.ts", 7) in authn
    assert {("priv.ts", 5), ("priv.ts", 6)} <= priv
    assert unset == {
        ("unset.ts", 15),
        ("unset.ts", 21),
        ("unset.ts", 27),
        ("unset.ts", 32),
    }
    assert mcp == {
        ("mcp_no_host.ts", 7),
        ("mcp_const_host.ts", 7),
    }


def test_mcp_self_attr_and_param_default_host(tmp_path):
    (tmp_path / "oop_server.py").write_text(
        "import os\n"
        "from fastmcp import FastMCP\n"
        "class AgentServer:\n"
        "    def __init__(self):\n"
        "        self.mcp_server = FastMCP('agent')\n"
        "    def serve(self, host: str = '0.0.0.0', transport: str = 'http'):\n"
        "        self.mcp_server.run(transport=transport, host=host)\n"
        "    def serve_safe(self, host: str = '127.0.0.1'):\n"
        "        self.mcp_server.run(transport='http', host=host)\n"
        "    def serve_caller_choice(self, host: str):\n"
        "        self.mcp_server.run(transport='http', host=host)\n"
        "    def serve_cond_branch(self, host: str = '127.0.0.1', public: bool = False):\n"
        "        if public:\n"
        "            host = '0.0.0.0'\n"
        "        self.mcp_server.run(transport='http', host=host)\n"
        "    def serve_req_fallback(self, host: str):\n"
        "        if not host:\n"
        "            host = '0.0.0.0'\n"
        "        self.mcp_server.run(transport='http', host=host)\n"
        "class OrEnvServer:\n"
        "    def __init__(self):\n"
        "        self.mcp = FastMCP('or-env')\n"
        "    def start(self):\n"
        "        host = os.getenv('MCP_HOST') or '0.0.0.0'\n"
        "        self.mcp.run(transport='sse', host=host)\n",
        encoding="utf-8",
    )
    (tmp_path / "sub_server.py").write_text(
        "import uvicorn\n"
        "from oop_server import AgentServer\n"
        "class SubServer(AgentServer):\n"
        "    def launch(self):\n"
        "        self.mcp_server.run(transport='http', host='0.0.0.0')\n"
        "    def launch_uvicorn(self):\n"
        "        self.app = self.mcp_server.http_app()\n"
        "        uvicorn.run(self.app, host='0.0.0.0')\n",
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_py(tmp_path) if f.rule == authz.MCP_HTTP_RULE]
    assert sorted((f.sink.file, f.sink.line) for f in findings) == [
        ("oop_server.py", 7),
        ("oop_server.py", 25),
        ("sub_server.py", 5),
        ("sub_server.py", 8),
    ]


def test_idor_async_mutations_self_methods_and_stmt_refinement(tmp_path):
    (tmp_path / "models.py").write_text(
        "from sqlalchemy import Column, Integer, String\n"
        "class ThreadORM:\n"
        "    __tablename__ = 'threads'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    owner_id = Column(Integer)\n"
        "    meta = Column(String)\n",
        encoding="utf-8",
    )
    (tmp_path / "service.py").write_text(
        "from sqlalchemy import delete, select, update\n"
        "from models import ThreadORM\n"
        "class OtherService:\n"
        "    async def _prepare(self, session, thread_id):\n"
        "        return None\n"
        "class OtherRepo:\n"
        "    async def update_thread_metadata(self, session, thread_id, meta):\n"
        "        return None\n"
        "    async def delete_thread(self, session, thread_id):\n"
        "        return None\n"
        "class ThreadRepo:\n"
        "    async def update_thread_metadata(self, session, thread_id, meta):\n"
        "        stmt = update(ThreadORM).where(ThreadORM.id == thread_id).values(meta=meta)\n"
        "        return await session.execute(stmt)\n"
        "    async def fetch_thread(self, session, thread_id):\n"
        "        stmt = select(ThreadORM).where(ThreadORM.id == thread_id).limit(1)\n"
        "        return await session.scalar(stmt)\n"
        "    async def delete_thread(self, session, thread_id):\n"
        "        stmt = delete(ThreadORM).where(ThreadORM.id == thread_id)\n"
        "        return await session.execute(stmt)\n"
        "class RunService:\n"
        "    def __init__(self, repo: ThreadRepo):\n"
        "        self.repo = repo\n"
        "    async def _prepare(self, session, thread_id, meta):\n"
        "        return await self.repo.update_thread_metadata(session, thread_id, meta)\n"
        "    async def create_run(self, session, body, user):\n"
        "        return await self._prepare(session, body.thread_id, 'x')\n"
        "    async def get_checked(self, session, thread_id, user):\n"
        "        row = await self.repo.fetch_thread(session, thread_id)\n"
        "        if row.owner_id != user.id:\n"
        "            raise PermissionError('denied')\n"
        "        return row\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "from pydantic import BaseModel\n"
        "from sqlalchemy import select\n"
        "from models import ThreadORM\n"
        "from service import RunService, ThreadRepo\n"
        "app = FastAPI()\n"
        "def get_current_user(): return {'id': 1}\n"
        "class RunCreate(BaseModel):\n"
        "    thread_id: int\n"
        "@app.post('/runs')\n"
        "async def create_run_ep(body: RunCreate, session=None, user=Depends(get_current_user)):\n"
        "    svc = RunService(ThreadRepo())\n"
        "    return await svc.create_run(session, body, user)\n"
        "@app.get('/threads/{thread_id}')\n"
        "async def checked_ep(thread_id: int, session=None, user=Depends(get_current_user)):\n"
        "    svc = RunService(ThreadRepo())\n"
        "    return await svc.get_checked(session, thread_id, user)\n"
        "@app.delete('/threads/{thread_id}')\n"
        "async def delete_ep(thread_id: int, session=None, user=Depends(get_current_user)):\n"
        "    repo: ThreadRepo = ThreadRepo()\n"
        "    return await repo.delete_thread(session, thread_id)\n"
        "@app.get('/refined/{thread_id}')\n"
        "async def refined_ep(thread_id: int, session=None, user=Depends(get_current_user)):\n"
        "    stmt = select(ThreadORM).where(ThreadORM.id == thread_id)\n"
        "    stmt = stmt.where(ThreadORM.owner_id == user.id)\n"
        "    return await session.scalar(stmt)\n"
        "@app.get('/cond-refined/{thread_id}')\n"
        "async def cond_refined_ep(thread_id: int, session=None, user=Depends(get_current_user)):\n"
        "    stmt = select(ThreadORM).where(ThreadORM.id == thread_id)\n"
        "    if user.prefers_mine_only:\n"
        "        stmt = stmt.where(ThreadORM.owner_id == user.id)\n"
        "    return await session.scalar(stmt)\n"
        "@app.post('/cache/{thread_id}')\n"
        "async def cache_update_ep(thread_id: int, user=Depends(get_current_user)):\n"
        "    cache = {}\n"
        "    payload = {thread_id: 'v'}\n"
        "    cache.update({'model': ThreadORM, 'id': payload.get(thread_id)})\n"
        "    return cache\n",
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_py(tmp_path) if f.rule == authz.IDOR_RULE]
    got = {(f.sink.file, f.sink.line) for f in findings}
    assert (
        ("service.py", 13) in got
    )  # 3-hop async create_run -> _prepare -> self.repo.update_thread_metadata (disambiguated vs OtherRepo)
    assert ("service.py", 19) in got  # delete(ThreadORM).where(...) via ThreadRepo
    assert (
        "routes.py",
        29,
    ) in got  # conditional stmt refinement under user.prefers_mine_only must NOT suppress
    assert ("service.py", 16) not in got  # get_checked awaits fetch_thread and checks row.owner_id
    assert ("routes.py", 24) not in got  # refined_ep unconditionally scopes stmt with owner_id
    assert (
        "routes.py",
        37,
    ) not in got  # dict cache.update({... payload.get(thread_id)}) is NOT an ORM query


def test_mcp_base_order_and_multi_or_env_host(tmp_path):
    (tmp_path / "bases.py").write_text(
        "import os\n"
        "from fastmcp import FastMCP\n"
        "class AlphaBase:\n"
        "    def __init__(self):\n"
        "        self.mcp = FastMCP('unauth')\n"
        "class ZetaAuthBase(AlphaBase):\n"
        "    def __init__(self):\n"
        "        self.mcp = FastMCP('auth', auth=object())\n"
        "class SubAuthed(ZetaAuthBase):\n"
        "    def start(self):\n"
        "        self.mcp.run(transport='http', host='0.0.0.0')\n"
        "class MultiEnv:\n"
        "    def __init__(self):\n"
        "        self.mcp = FastMCP('multi')\n"
        "    def start(self):\n"
        "        host = os.getenv('A', '').strip() or os.getenv('B') or '0.0.0.0'\n"
        "        self.mcp.run(transport='http', host=host)\n",
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_py(tmp_path) if f.rule == authz.MCP_HTTP_RULE]
    assert sorted((f.sink.file, f.sink.line) for f in findings) == [("bases.py", 17)]


def test_idor_round_20b_regressions(tmp_path):
    (tmp_path / "models.py").write_text(
        "from sqlalchemy import Column, Integer, String\n"
        "class Note:\n"
        "    __tablename__ = 'notes'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    owner_id = Column(Integer)\n"
        "    updated_by = Column(Integer)\n"
        "    meta = Column(String)\n",
        encoding="utf-8",
    )
    (tmp_path / "svc.py").write_text(
        "from sqlalchemy import select\n"
        "from models import Note\n"
        "class BaseSvc:\n"
        "    async def _fetch(self, session, note_id, user):\n"
        "        return await session.scalar(select(Note).where(Note.id == note_id))\n"
        "class SafeSubSvc(BaseSvc):\n"
        "    async def _fetch(self, session, note_id, user):\n"
        "        return await session.scalar(\n"
        "            select(Note).where(Note.id == note_id, Note.owner_id == user.id)\n"
        "        )\n"
        "    async def run(self, session, note_id, user):\n"
        "        return await self._fetch(session, note_id, user)\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "from fastapi import FastAPI, Depends, HTTPException\n"
        "from pydantic import BaseModel\n"
        "from sqlalchemy import select, update\n"
        "from models import Note\n"
        "from svc import SafeSubSvc\n"
        "app = FastAPI()\n"
        "def get_current_user(): return {'id': 1}\n"
        "class PatchBody(BaseModel):\n"
        "    owner_id: int\n"
        "@app.post('/audit/{note_id}')\n"
        "async def audit_update(note_id: int, session=None, user=Depends(get_current_user)):\n"
        "    stmt = update(Note).where(Note.id == note_id).values(updated_by=user.id)\n"
        "    return await session.execute(stmt)\n"
        "@app.get('/scalar-one/{note_id}')\n"
        "async def scalar_one_ep(note_id: int, session=None, user=Depends(get_current_user)):\n"
        "    return (await session.execute(select(Note).where(Note.id == note_id))).scalar_one_or_none()\n"
        "@app.get('/same-fn-check/{note_id}')\n"
        "async def same_fn_check(note_id: int, session=None, user=Depends(get_current_user)):\n"
        "    stmt = select(Note).where(Note.id == note_id).limit(1)\n"
        "    row = await session.scalar(stmt)\n"
        "    if row.owner_id != user.id:\n"
        "        raise HTTPException(403)\n"
        "    return row\n"
        "@app.get('/new-var-scoped/{note_id}')\n"
        "async def new_var_scoped(note_id: int, session=None, user=Depends(get_current_user)):\n"
        "    base = select(Note).where(Note.id == note_id)\n"
        "    scoped = base.where(Note.owner_id == user.id)\n"
        "    return await session.scalar(scoped)\n"
        "@app.get('/reuse-stmt/{note_id}')\n"
        "async def reuse_stmt(note_id: int, session=None, user=Depends(get_current_user)):\n"
        "    stmt = select(Note).where(Note.id == note_id)\n"
        "    await session.execute(stmt)\n"
        "    stmt = select(Note).where(Note.owner_id == user.id)\n"
        "    return await session.execute(stmt)\n"
        "@app.delete('/del-get/{note_id}')\n"
        "def del_get(note_id: int, db=None, user=Depends(get_current_user)):\n"
        "    return db.get(Note, note_id).delete()\n"
        "@app.post('/checked-body')\n"
        "def checked_body(body: PatchBody, db=None, user=Depends(get_current_user)):\n"
        "    if body.owner_id != user.id:\n"
        "        raise HTTPException(403)\n"
        "    return db.query(Note).filter_by(owner_id=body.owner_id).first()\n"
        "@app.get('/override/{note_id}')\n"
        "async def override_ep(note_id: int, session=None, user=Depends(get_current_user)):\n"
        "    svc = SafeSubSvc()\n"
        "    return await svc.run(session, note_id, user)\n",
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_py(tmp_path) if f.rule == authz.IDOR_RULE]
    got = {(f.sink.file, f.sink.line) for f in findings}
    assert ("routes.py", 12) in got  # .values(updated_by=user.id) does NOT scope
    assert ("routes.py", 16) in got  # (await session.execute(...)).scalar_one_or_none()
    assert ("routes.py", 31) in got  # earlier unscoped stmt executed before reuse
    assert ("routes.py", 37) in got  # db.get(Note, note_id).delete()
    assert ("routes.py", 19) not in got  # same-fn check on row from session.scalar(stmt)
    assert ("routes.py", 26) not in got  # scoped = base.where(Note.owner_id == user.id)
    assert ("routes.py", 42) not in got  # checked body.owner_id
    assert ("svc.py", 5) not in got  # SafeSubSvc overrides BaseSvc._fetch


def test_ts_route_reading_req_user_not_flagged(tmp_path):
    (tmp_path / "express_user.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        'app.get("/a", requireAuth, (req: any, res: any) => res.send("a"));\n'
        'app.get("/b", requireAuth, (req: any, res: any) => res.send("b"));\n'
        'app.get("/discover", (req: any, res: any) => {\n'
        "  res.json({ dir: req.user.directories });\n"
        "});\n"
        'app.get("/profile", (request: any, res: any) => {\n'
        "  res.json({ id: request.user.id });\n"
        "});\n"
        'app.get("/open", (_req: any, res: any) => res.send("open"));\n',
        encoding="utf-8",
    )
    (tmp_path / "hono_user.ts").write_text(
        'import { Hono } from "hono";\n'
        "const app = new Hono();\n"
        "const authMw = async (c: any, next: any) => await next();\n"
        'app.use("/admin/*", authMw);\n'
        'app.get("/admin/a", (c) => c.text("a"));\n'
        'app.get("/admin/b", (c) => c.text("b"));\n'
        'app.get("/me", (c: any) => c.json({ user: c.get("user") }));\n'
        'app.get("/leak", (c) => c.text("open"));\n',
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_ts(tmp_path) if f.rule == authz.TS_AUTHN_RULE]
    got = {(f.sink.file, f.sink.line) for f in findings}
    assert got == {
        ("express_user.ts", 12),
        ("hono_user.ts", 8),
    }


def test_ts_route_user_round_21_regressions(tmp_path):
    # Optional-auth middleware assigning req.user without refusing must NOT silence open routes.
    # Express req.get("user") (header), optional-chained req.user?.id, and coalesced c.get("user")
    # must remain flagged.
    (tmp_path / "opt_auth.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        "function requireAuth(req: any, res: any, next: any) { next(); }\n"
        "function tryParseCookie(_req: any) { return null; }\n"
        "app.use((req: any, _res: any, next: any) => { req.user = tryParseCookie(req); next(); });\n"
        'app.get("/a", requireAuth, (_req: any, res: any) => res.send("a"));\n'
        'app.get("/b", requireAuth, (_req: any, res: any) => res.send("b"));\n'
        'app.get("/c", requireAuth, (_req: any, res: any) => res.send("c"));\n'
        'app.get("/hdr", (req: any, res: any) => res.json({ u: req.get("user") }));\n'
        'app.get("/opt", (req: any, res: any) => res.json({ by: req.user?.id ?? "anon" }));\n'
        'app.get("/leak", (_req: any, res: any) => res.send("leak"));\n',
        encoding="utf-8",
    )
    (tmp_path / "hono_opt.ts").write_text(
        'import { Hono } from "hono";\n'
        "const app = new Hono();\n"
        "const authMw = async (c: any, next: any) => await next();\n"
        'app.use("/admin/*", authMw);\n'
        'app.get("/admin/a", (c) => c.text("a"));\n'
        'app.get("/admin/b", (c) => c.text("b"));\n'
        'app.get("/maybe", (c: any) => c.json({ user: c.get("user") ?? null }));\n',
        encoding="utf-8",
    )
    findings = [f for f in authz.scan_ts(tmp_path) if f.rule == authz.TS_AUTHN_RULE]
    got = {(f.sink.file, f.sink.line) for f in findings}
    assert got == {
        ("opt_auth.ts", 9),
        ("opt_auth.ts", 10),
        ("opt_auth.ts", 11),
        ("hono_opt.ts", 7),
    }


def test_py_callee_lookups_skips_parsing_unrelated_method_files(tmp_path, monkeypatch):
    (tmp_path / "svc_a.py").write_text(
        "class Alpha:\n    def get(self, item_id):\n        return item_id\n",
        encoding="utf-8",
    )
    (tmp_path / "svc_b.py").write_text(
        "class Beta:\n    def get(self, item_id):\n        return item_id\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "def handler(store, item_id):\n    return store.get(item_id)\n",
        encoding="utf-8",
    )
    repo = authz._py_repo(tmp_path)
    parsed: list[str] = []
    real_node = repo.trees.node

    def spy_node(rel, lineno, name, is_class):
        parsed.append(rel)
        return real_node(rel, lineno, name, is_class)

    monkeypatch.setattr(repo.trees, "node", spy_node)
    app_tree = repo.trees["app.py"]
    fn = app_tree.body[0]
    call = fn.body[0].value
    assert (
        authz._py_callee_lookups(repo, "app.py", call, {"item_id"}, set(), 0, frozenset(), fn)
        is None
    )
    assert parsed == []


def test_py_calls_gate_uses_precomputed_summary_and_respects_deadline(tmp_path, monkeypatch):
    (tmp_path / "helpers.py").write_text(
        "def check_role(user):\n"
        "    if not user.is_admin:\n"
        "        raise PermissionError()\n"
        "def step_one(user):\n"
        "    return check_role(user)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "from helpers import step_one\n"
        "app = FastAPI()\n"
        "def get_current_user():\n"
        "    return step_one(None)\n"
        "@app.get('/admin/items', dependencies=[Depends(get_current_user)])\n"
        "def admin_items(q: str):\n"
        "    return q\n",
        encoding="utf-8",
    )
    repo = authz._py_repo(tmp_path)
    parsed: list[str] = []
    real_node = repo.trees.node

    def spy_node(rel, lineno, name, is_class):
        parsed.append(rel)
        return real_node(rel, lineno, name, is_class)

    monkeypatch.setattr(repo.trees, "node", spy_node)
    assert authz._py_calls_gate_loc(repo, "app.py", 4, 0, set()) is True
    assert parsed == []
    assert authz.scan_py(tmp_path, deadline=0.0) == []


def test_py_collection_lookups_handles_call_and_subscript_callees(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI, Depends\n"
        "app = FastAPI()\n"
        "def get_current_user():\n"
        "    return {'id': 1}\n"
        "def get_fetcher():\n"
        "    return lambda item_id: []\n"
        "dispatch = {'a': lambda item_id: []}\n"
        "@app.get('/items/{item_id}')\n"
        "def read_chained(item_id: int, user=Depends(get_current_user)):\n"
        "    return get_fetcher()(item_id)\n"
        "@app.get('/dispatch/{kind}/{item_id}')\n"
        "def read_subscript(kind: str, item_id: int, user=Depends(get_current_user)):\n"
        "    return dispatch[kind](item_id)\n",
        encoding="utf-8",
    )
    findings = authz.scan_py(tmp_path)
    assert isinstance(findings, list)
    # Also directly exercise _py_method_candidate_locators and _py_method_candidates
    # when `found` is non-empty and call.func is an ast.Call or ast.Subscript.
    import ast as _ast

    repo = authz._py_repo(tmp_path)
    chained = _ast.parse("get_fetcher()(item_id)").body[0].value
    sub_call = _ast.parse("dispatch[kind](item_id)").body[0].value
    caller = _ast.parse("def f(): pass").body[0]
    for call_node in (chained, sub_call):
        assert (
            authz._py_method_candidate_locators(
                repo, "app.py", call_node, caller, [("app.py", 1, "dummy")]
            )
            == []
        )
        assert (
            authz._py_method_candidates(repo, "app.py", call_node, caller, [("app.py", caller)])
            == []
        )
