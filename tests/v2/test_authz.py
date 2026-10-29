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
