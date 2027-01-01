"""Tests for rowan2.entries: how an attacker reaches a finding's source, for a validator."""

import textwrap

from rowan2 import entries
from rowan2.schema import EvidenceTier, Finding, FlowStep, Severity, SourceKind, StepKind


def write(root, files):
    for name, src in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(src))


def finding(source, *later, sink=("app.py", 99), kind=SourceKind.http_input):
    file, line, snippet = source
    flow = [FlowStep(file=file, line=line, snippet=snippet, kind=StepKind.source)]
    flow += [FlowStep(file=f, line=n, snippet=s, kind=StepKind.propagate) for f, n, s in later]
    flow.append(FlowStep(file=sink[0], line=sink[1], snippet="x", kind=StepKind.sink))
    return Finding(
        rule="py-code-execution.http_input",
        cwe="CWE-94",
        base_severity=Severity.critical,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=kind,
        flow=flow,
        message="m",
    )


def entries_of(root, f):
    (out,) = entries.attach(root, [f])
    return [e.model_dump(mode="json") for e in out.entries]


FLASK = {
    "app.py": """\
        from flask import Flask, request
        from api import search
        app = Flask(__name__)
        app.register_blueprint(search.bp, url_prefix="/v2")

        @app.route("/run", methods=["POST", "GET"])
        def run():
            expr = request.form["expr"]
            return str(eval(expr))
        """,
    "api/search.py": """\
        from flask import Blueprint, request
        bp = Blueprint("search", __name__, url_prefix="/search")

        @bp.post("/ask")
        def ask():
            data = request.get_json(force=True, silent=True) or {}
            limit = data.get("limit", 10)
            question = data.get("question", "")
            return str(eval(question))
        """,
}


def test_flask_form_field_on_the_source_line(tmp_path):
    write(tmp_path, FLASK)
    got = entries_of(tmp_path, finding(("app.py", 8, "request.form")))
    assert got == [
        {
            "kind": "http",
            "framework": "flask",
            "methods": ["POST", "GET"],
            "path": "/run",
            "tool": None,
            "field": "expr",
            "location": "form",
        }
    ]


def test_flask_body_bound_to_a_variable_follows_the_flow_to_its_field(tmp_path):
    write(tmp_path, FLASK)
    f = finding(
        ("api/search.py", 6, "request.get_json(force=True, silent=True)"),
        ("api/search.py", 6, "data"),
        ("api/search.py", 8, "question"),
    )
    (entry,) = entries_of(tmp_path, f)
    assert entry["path"] == "/v2/ask"  # the registration's url_prefix replaces the blueprint's
    assert (entry["field"], entry["location"]) == ("question", "json")


def test_a_flask_field_the_flow_does_not_show_is_left_unknown(tmp_path):
    write(tmp_path, FLASK)
    f = finding(("api/search.py", 6, "request.get_json(force=True, silent=True)"))
    (entry,) = entries_of(tmp_path, f)
    assert entry["field"] is None and entry["location"] == "json"


FASTAPI = {
    "main.py": """\
        from typing import Annotated
        from fastapi import APIRouter, FastAPI, Header, Query
        app = FastAPI()
        router = APIRouter(prefix="/items")

        @router.get("/{item_id}/run")
        def run(item_id: str, expr: str, token: Annotated[str, Header()] = ""):
            return str(eval(expr + item_id + token))

        app.include_router(router, prefix="/api")
        """,
}


def test_fastapi_parameters_get_their_location(tmp_path):
    write(tmp_path, FASTAPI)
    got = {}
    for name in ("item_id", "expr", "token"):
        (entry,) = entries_of(tmp_path, finding(("main.py", 7, name), sink=("main.py", 8)))
        assert (entry["framework"], entry["methods"], entry["path"]) == (
            "fastapi",
            ["GET"],
            "/api/items/{item_id}/run",
        )
        got[name] = entry["location"]
    assert got == {"item_id": "path", "expr": "query", "token": "header"}


def test_only_http_findings_inside_a_route_get_an_entry(tmp_path):
    write(tmp_path, FLASK)
    outside = finding(("app.py", 3, "request.form"))  # not inside any handler
    tool = finding(("app.py", 8, "request.form"), kind=SourceKind.tool_param)
    assert [f.entries for f in entries.attach(tmp_path, [outside, tool])] == [[], []]


def test_a_handler_mounted_twice_gets_an_entry_per_mount(tmp_path):
    write(
        tmp_path,
        {
            "main.py": """\
                from fastapi import APIRouter, FastAPI
                app = FastAPI()
                router = APIRouter()

                @router.post("/run")
                def run(expr: str):
                    return str(eval(expr))

                app.include_router(router, prefix="/v1")
                app.include_router(router, prefix="/v2")
                """
        },
    )
    got = entries_of(tmp_path, finding(("main.py", 6, "expr"), sink=("main.py", 7)))
    assert sorted(e["path"] for e in got) == ["/v1/run", "/v2/run"]


def test_fastapi_model_parameters_are_the_json_body_and_enums_the_query(tmp_path):
    write(
        tmp_path,
        {
            "models.py": """\
                from enum import Enum
                from pydantic import BaseModel
                class Code(BaseModel):
                    code: str
                class Mode(str, Enum):
                    fast = "fast"
                """,
            "main.py": """\
                from fastapi import FastAPI
                from models import Code, Mode
                app = FastAPI()

                @app.post("/code")
                def run(raw: Code, mode: Mode, n: int | None = None):
                    return str(eval(raw.code + mode + str(n)))
                """,
        },
    )
    got = {}
    for name in ("raw", "mode", "n"):
        (entry,) = entries_of(tmp_path, finding(("main.py", 6, name), sink=("main.py", 7)))
        got[name] = (entry["field"], entry["location"])
    # The body is the model itself: its field the flow reads, not the parameter's name.
    assert got == {"raw": ("code", "json"), "mode": ("mode", "query"), "n": ("n", "query")}


MCP = {
    "server.py": """\
        from enum import Enum
        from mcp.server import Server
        from mcp.server.fastmcp import FastMCP

        class Tools(str, Enum):
            RUN = "run_script"
        STATUS = "git_status"

        server = Server("s")
        fast = FastMCP("f")

        @server.call_tool()
        async def call(name: str, arguments: dict):
            if name == Tools.RUN:
                script = arguments.get("script")
                return exec(script)
            elif name == STATUS:
                path = arguments["repo_path"]
                return open(path).read()
            match name:
                case Tools.RUN:
                    other = arguments["code"]
                    return exec(other)
                case unknown.NAME:
                    guessed = arguments["code"]
                    return exec(guessed)

        @fast.tool(name="calc")
        def compute(expr: str) -> str:
            return str(eval(expr))

        @fast.tool()
        def read_file(path: str) -> str:
            return open(path).read()
        """,
}


def test_mcp_tools_get_the_name_the_server_serves(tmp_path):
    write(tmp_path, MCP)
    cases = {
        15: ("arguments", "run_script", "script"),
        18: ("arguments", "git_status", "repo_path"),
        22: ("arguments", "run_script", "code"),
        29: ("expr", "calc", "expr"),
        33: ("path", "read_file", "path"),
    }
    for line, (snippet, tool, field) in cases.items():
        f = finding(
            ("server.py", line, snippet), sink=("server.py", line + 1), kind=SourceKind.tool_param
        )
        (entry,) = entries_of(tmp_path, f)
        assert (entry["kind"], entry["tool"], entry["field"]) == ("mcp", tool, field), line
        assert entry["location"] == "arguments"


def test_an_mcp_branch_whose_tool_name_cannot_be_resolved_gets_no_entry(tmp_path):
    write(tmp_path, MCP)
    f = finding(("server.py", 25, "guessed"), sink=("server.py", 26), kind=SourceKind.tool_param)
    assert entries_of(tmp_path, f) == []


def test_indirect_and_cross_module_mcp_registrations_get_entries(tmp_path):
    write(
        tmp_path,
        {
            "server.py": """\
                from mcp.server.fastmcp import FastMCP
                from tools import register_tools

                mcp = FastMCP("app")

                def export_one(path: str):
                    return open(path).read()

                def export_two(path: str):
                    return open(path).read()

                def added(path: str):
                    return open(path).read()

                mcp.tool()(export_one)
                mcp.tool(name="custom_two")(export_two)
                mcp.add_tool(added, name="added_tool")
                register_tools(mcp)
                """,
            "tools.py": """\
                def variant_export(path: str):
                    return open(path).read()

                def register_tools(mcp):
                    mcp.tool(name="export_variant")(variant_export)
                """,
        },
    )
    cases = [
        ("server.py", 6, "path", "export_one"),
        ("server.py", 9, "path", "custom_two"),
        ("server.py", 12, "path", "added_tool"),
        ("tools.py", 1, "path", "export_variant"),
    ]
    for file, line, param, tool_name in cases:
        f = finding((file, line, param), sink=(file, line + 1), kind=SourceKind.tool_param)
        (entry,) = entries_of(tmp_path, f)
        assert (entry["kind"], entry["framework"], entry["tool"], entry["field"]) == (
            "mcp",
            "fastmcp",
            tool_name,
            param,
        )
        assert entry["location"] == "arguments"


def test_fastapi_body_model_lists_required_fields_with_simple_types(tmp_path):
    write(
        tmp_path,
        {
            "models.py": """\
                from enum import Enum
                from typing import Any, ClassVar, Optional
                from uuid import UUID
                from pydantic import BaseModel, Field

                class Mode(str, Enum):
                    fast = "fast"

                class Nested(BaseModel):
                    x: int

                class BasePayload(BaseModel):
                    tenant_id: UUID
                    overridden: str

                class UpdatePayload(BasePayload):
                    code: str
                    overridden: str = "safe"
                    tags: list[str] = Field(...)
                    meta: dict[str, Any] = Field()
                    mode: Mode
                    nested: Nested
                    opt_a: Optional[str] = None
                    opt_b: str = Field(default="hi")
                    opt_c: list[str] = Field(default_factory=list)
                    _private: str
                    model_config: dict[str, Any]
                    shared: ClassVar[str]
                """,
            "main.py": """\
                from fastapi import FastAPI
                from models import UpdatePayload
                app = FastAPI()

                @app.post("/update")
                def update(body: UpdatePayload):
                    return str(eval(body.code))
                """,
        },
    )
    (entry,) = entries_of(tmp_path, finding(("main.py", 6, "body"), sink=("main.py", 7)))
    assert (entry["field"], entry["location"]) == ("code", "json")
    assert entry["required_fields"] == {
        "code": "str",
        "meta": "dict",
        "mode": "str",
        "nested": "object",
        "tags": "list",
        "tenant_id": "uuid",
    }
    write(tmp_path, FLASK)
    (flask_entry,) = entries_of(tmp_path, finding(("app.py", 8, "request.form")))
    assert "required_fields" not in flask_entry


def test_in_process_agent_tools_get_agent_entries(tmp_path):
    write(
        tmp_path,
        {
            "lc.py": """\
                from langchain_core.tools import StructuredTool, tool

                @tool("calc")
                def compute(expr: str) -> str:
                    return str(eval(expr))

                def run_cmd(cmd: str) -> str:
                    return cmd

                runner = StructuredTool.from_function(func=run_cmd, name="runner")
                """,
            "crew.py": """\
                from crewai import tool

                @tool
                def fetch(url: str) -> str:
                    return url
                """,
            "oai.py": """\
                from agents import function_tool

                @function_tool(name_override="exec_sql")
                def query(sql: str) -> str:
                    return sql
                """,
            "pai.py": """\
                from pydantic_ai import Agent
                agent = Agent("openai:gpt-4o")

                @agent.tool
                def shell(cmd: str) -> str:
                    return cmd
                """,
            "reg.py": """\
                def run_query(sql: str) -> str:
                    return sql

                TOOLS = {"query_db": run_query}
                """,
        },
    )
    cases = [
        ("lc.py", 4, "expr", "langchain", "calc"),
        ("lc.py", 7, "cmd", "langchain", "runner"),
        ("crew.py", 4, "url", "crewai", "fetch"),
        ("oai.py", 4, "sql", "openai-agents", "exec_sql"),
        ("pai.py", 5, "cmd", "pydantic-ai", "shell"),
        ("reg.py", 1, "sql", "agent", "query_db"),
    ]
    for file, line, param, framework, tool_name in cases:
        f = finding((file, line, param), sink=(file, line + 1), kind=SourceKind.tool_param)
        (entry,) = entries_of(tmp_path, f)
        assert (
            entry["kind"],
            entry["framework"],
            entry["tool"],
            entry["field"],
            entry["location"],
        ) == ("agent", framework, tool_name, param, "arguments"), file


def test_only_a_fastmcp_tool_is_an_mcp_tool_and_its_source_is_the_named_parameter(tmp_path):
    write(
        tmp_path,
        {
            "tools.py": """\
                from langchain.tools import tool
                from mcp.server.fastmcp import FastMCP
                mcp = FastMCP("f")

                @tool
                def lc(expr: str) -> str:
                    return str(eval(expr))

                @mcp.tool()
                def two(a: str, b: str) -> str:
                    return str(eval(b))
                """,
        },
    )
    lc = finding(("tools.py", 6, "expr"), sink=("tools.py", 7), kind=SourceKind.tool_param)
    (lc_entry,) = entries_of(tmp_path, lc)
    # A LangChain tool is an in-process agent tool, not served over MCP.
    assert (lc_entry["kind"], lc_entry["framework"], lc_entry["tool"], lc_entry["field"]) == (
        "agent",
        "langchain",
        "lc",
        "expr",
    )
    two = finding(("tools.py", 10, "b"), sink=("tools.py", 11), kind=SourceKind.tool_param)
    (entry,) = entries_of(tmp_path, two)
    assert (entry["kind"], entry["tool"], entry["field"]) == ("mcp", "two", "b")


def test_thermos_entries_edge_cases(tmp_path):
    write(
        tmp_path,
        {
            "nested.py": """\
                from mcp.server.fastmcp import FastMCP

                def register(server: FastMCP):
                    @server.tool(name="nested_mcp")
                    def inner(path: str):
                        return open(path).read()

                def direct_alias(path: str):
                    return open(path).read()

                srv = FastMCP("app")
                srv.tool(direct_alias, name="custom_direct")
                """,
            "fake_mcp.py": """\
                from fake import FastMCP
                srv = FastMCP("fake")

                def not_mcp(path: str):
                    return open(path).read()

                srv.tool()(not_mcp)
                """,
            "fw.py": """\
                import langchain_core
                from crewai import tool
                from fastmcp.tools import Tool

                @tool
                def crew_fn(arg: str) -> str:
                    return arg

                def mcp_wrapped(arg: str) -> str:
                    return arg

                srv.add_tool(Tool.from_function(mcp_wrapped))
                """,
            "pkg/__init__.py": "",
            "pkg/base.py": """\
                from pydantic import BaseModel, Field

                class BasePayload(BaseModel):
                    org_id: str = Field(default=...)
                """,
            "pkg/models.py": """\
                from typing import Annotated
                from .base import BasePayload

                class RealPayload(BasePayload):
                    code: str
                """,
            "pkg/api.py": """\
                from typing import Annotated
                from fastapi import Body, FastAPI
                from .models import RealPayload as Req

                app = FastAPI()

                @app.post("/run")
                def run(body: Annotated[Req, Body()]):
                    return str(eval(body.code))
                """,
        },
    )
    nested_f = finding(("nested.py", 5, "path"), sink=("nested.py", 6), kind=SourceKind.tool_param)
    (e1,) = entries_of(tmp_path, nested_f)
    assert (e1["kind"], e1["tool"]) == ("mcp", "nested_mcp")

    alias_f = finding(("nested.py", 8, "path"), sink=("nested.py", 9), kind=SourceKind.tool_param)
    (e2,) = entries_of(tmp_path, alias_f)
    assert (e2["kind"], e2["tool"]) == ("mcp", "custom_direct")

    fake_f = finding(
        ("fake_mcp.py", 4, "path"), sink=("fake_mcp.py", 5), kind=SourceKind.tool_param
    )
    assert entries_of(tmp_path, fake_f) == []

    crew_f = finding(("fw.py", 6, "arg"), sink=("fw.py", 7), kind=SourceKind.tool_param)
    (e3,) = entries_of(tmp_path, crew_f)
    assert (e3["kind"], e3["framework"]) == ("agent", "crewai")

    mcp_wrap_f = finding(("fw.py", 9, "arg"), sink=("fw.py", 10), kind=SourceKind.tool_param)
    assert entries_of(tmp_path, mcp_wrap_f) == []

    req_f = finding(("pkg/api.py", 8, "body"), sink=("pkg/api.py", 9))
    (e4,) = entries_of(tmp_path, req_f)
    assert (e4["field"], e4["location"]) == ("body", "json")
    assert e4["required_fields"] == {"code": "str", "org_id": "str"}

    import ast

    assert entries._unwrap_model_name(ast.parse("Annotated[()]", mode="eval").body) is None
    assert (
        entries._simple_type(
            tmp_path, {}, lambda: {}, "pkg/api.py", ast.parse("Annotated[()]", mode="eval").body
        )
        == "any"
    )


def test_a_fastapi_request_object_is_not_a_body_model(tmp_path):
    write(
        tmp_path,
        {
            "main.py": """\
                from fastapi import FastAPI, Request
                app = FastAPI()

                @app.post("/run")
                async def run(request: Request):
                    return str(eval(request.query_params["q"]))
                """,
        },
    )
    (entry,) = entries_of(tmp_path, finding(("main.py", 5, "request"), sink=("main.py", 6)))
    assert (entry["field"], entry["location"]) == (None, None)


def _flow(f):
    return [(s.kind.value, s.line, s.snippet) for s in f.flow]


def test_a_tool_param_source_inside_the_body_moves_to_the_parameter(tmp_path):
    """opengrep matches a tool parameter's name anywhere in the function, so the source
    can be a use on the sink line. The validator needs the parameter itself: the source
    moves there and the use stays as the next step. The finding id does not change."""
    write(
        tmp_path,
        {
            "tools.py": """\
                import requests
                TOOLS = [{"name": "fetch", "parameters": {"type": "object"}}]

                class Box:
                    def call(self, name, args):
                        return getattr(self, name)(**args)

                    def fetch(self, url: str) -> str:
                        if not url.startswith("http"):
                            return "no"
                        return requests.get(url).text
                """,
        },
    )
    f = finding(("tools.py", 11, "url"), sink=("tools.py", 11), kind=SourceKind.tool_param)
    (out,) = entries.attach(tmp_path, [f])
    assert _flow(out)[:2] == [("source", 8, "url"), ("propagate", 11, "url")]
    assert out.id == f.id and out.entries == []


def test_a_fastmcp_tool_read_in_its_body_gets_its_field(tmp_path):
    """A multi-line signature, the argument passed on to a helper in the body."""
    write(
        tmp_path,
        {
            "server.py": """\
                from mcp.server.fastmcp import FastMCP
                mcp = FastMCP("x")

                @mcp.tool()
                def write_file(
                    filepath: str,
                    data: str,
                ) -> str:
                    full = resolve(filepath)
                    return open(full, "w").write(data)
                """,
        },
    )
    f = finding(("server.py", 9, "filepath"), sink=("server.py", 10), kind=SourceKind.tool_param)
    (out,) = entries.attach(tmp_path, [f])
    (entry,) = [e.model_dump(mode="json") for e in out.entries]
    assert (entry["tool"], entry["field"]) == ("write_file", "filepath")
    assert _flow(out)[0] == ("source", 6, "filepath")


def test_a_tool_param_source_already_at_the_parameter_is_unchanged(tmp_path):
    write(tmp_path, {"t.py": "def f(x):\n    return eval(x)\n"})
    f = finding(("t.py", 1, "x"), sink=("t.py", 2), kind=SourceKind.tool_param)
    (out,) = entries.attach(tmp_path, [f])
    assert out.flow == f.flow


def test_unparseable_route_like_python_file_does_not_crash_py_routes(tmp_path):
    """Regression test for Phase 1 KeyError crashes (cookiecutter-flask, Flask-AppBuilder,
    adminset): unparseable .py files matching route hints must be skipped before hint sets."""
    write(
        tmp_path,
        {
            "app.py": """\
                from fastapi import FastAPI
                app = FastAPI()

                @app.get("/ok")
                def ok():
                    return {"ok": True}
                """,
            "{{cookiecutter.app_name}}/{{cookiecutter.app_name}}/app.py": """\
                from flask import Flask
                app = Flask(__name__)

                @app.route("/x")
                def x():
                    return "{{cookiecutter.title}}"
                    if {% if True %}: pass
                """,
            "bin/legacy.py": """\
                @app.route("/y")
                def y():
                    print "python2 syntax error"
                """,
        },
    )
    from rowan2 import authz

    routes = authz.py_routes(tmp_path)
    assert any(path == "/ok" for _, _, _, _, path in routes)
    f = finding(("app.py", 5, "ok"), sink=("app.py", 6))
    assert entries.attach(tmp_path, [f]) is not None
