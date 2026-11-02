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


@pytest.mark.xfail(strict=True, reason="pending: a check in a non-default branch counts as one")
def test_idor_check_only_in_a_non_default_branch(tmp_path):
    root = _idor_app(tmp_path, routes=IDOR_BRANCH_ONLY)
    assert ("app/routes.py", 13) in _idor_found(root)


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_reports_idor_only_with_the_flag(tmp_path):
    root = _idor_app(tmp_path)
    rules = load_rules()
    assert authz.IDOR_RULE not in {f.rule for f in scan(root, rules).findings}
    found = {f.rule for f in scan(root, rules, authz=True).findings}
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
