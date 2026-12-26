"""Tests for store taint (second-order flows): rowan2.stores and the store walks in
rowan2.crossfile, through rowan2.scan.

Each case under fixtures/stores/ is scanned as its own repo, one vulnerable and one
safe case per store kind. A vulnerable case marks each expected sink line with
`# expect: store`; a case without markers must stay clean.
"""

import ast
import re
from functools import cache
from pathlib import Path

import pytest
from pydantic import ValidationError

from rowan2 import opengrep, stores
from rowan2.resolve_py import LangserverError, find_langserver
from rowan2.resolve_ts import ResolverError, find_node
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import EvidenceTier, ScanResult, Severity, SourceKind, StepKind

FIXTURES = Path(__file__).parent / "fixtures" / "stores"
EXPECT = re.compile(r"#\s*expect:\s*(\w+)")
CASES = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir())


def _have_langserver() -> bool:
    try:
        find_langserver()
    except LangserverError:
        return False
    return True


needs_engines = pytest.mark.skipif(
    opengrep.find_opengrep() is None or not _have_langserver(),
    reason="needs Opengrep and a basedpyright-langserver (set ROWAN2_PYRIGHT)",
)


@cache
def _scan(case: str) -> ScanResult:
    return scan(FIXTURES / case, load_rules())


def _expected(case: str) -> set[tuple[str, int, str]]:
    marks = set()
    for f in sorted((FIXTURES / case).rglob("*.py")):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = EXPECT.search(line)
            if m:
                marks.add((f.relative_to(FIXTURES / case).as_posix(), n, m.group(1)))
    return marks


def test_every_store_kind_has_a_vulnerable_and_a_safe_case():
    kinds = {c.split("_")[0] for c in CASES}
    assert kinds == {"orm", "vector", "graph", "queue", "mcp", "cache", "sql", "file"}
    for case in CASES:
        assert _expected(case) or case.endswith("_safe"), case


@needs_engines
@pytest.mark.parametrize("case", CASES)
def test_case_finds_exactly_the_marked_sinks(case):
    got = {(f.sink.file, f.sink.line, f.source_kind.value) for f in _scan(case).findings}
    assert got == _expected(case)


@needs_engines
def test_flow_runs_from_the_real_source_through_the_write_and_the_read():
    (f,) = _scan("orm_sqlalchemy").findings
    assert f.rule == "py-command-injection.store"
    assert f.source_kind == SourceKind.store
    assert f.flow[0].kind == StepKind.source
    assert f.flow[0].file == "app/api.py"
    assert f.flow[-1].kind == StepKind.sink
    notes = [(s.file, s.note) for s in f.flow if s.note]
    assert notes == [
        ("app/api.py", "stored in sqlalchemy-model app.models.Probe[host]"),
        ("app/worker.py", "read back from sqlalchemy-model app.models.Probe[host]"),
    ]
    assert f.assumptions == []
    assert f.severity == Severity.critical


@needs_engines
def test_dynamic_key_is_an_assumption_and_lowers_severity():
    (f,) = _scan("graph_dynamic_key").findings
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [
        ("store-key-match", "app/graph.py", 15)
    ]
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


@needs_engines
def test_a_column_read_is_exact_and_a_row_read_whole_is_an_assumption():
    by_line = {f.sink.line: f for f in _scan("sql_sqlite").findings}
    column, whole = by_line[16], by_line[22]
    assert column.assumptions == []
    assert column.severity == Severity.critical
    assert [(a.kind, a.file, a.line) for a in whole.assumptions] == [
        ("store-key-match", "app/worker.py", 21)
    ]
    assert whole.severity == Severity.high


# -- the index, without engines -----------------------------------------------


def _index(tmp_path: Path, files: dict[str, str]):
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return stores.index(tmp_path, sorted(files), stores.load_stores())


MODEL = (
    "from django.db import models\n\nclass Invoice(models.Model):\n    notes = models.TextField()\n"
)


def test_same_named_models_in_two_apps_are_different_stores(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "billing/models.py": MODEL,
            "support/models.py": MODEL,
            "billing/views.py": (
                "from billing.models import Invoice\n\n"
                "def make(request):\n    Invoice(notes=request.POST['memo']).save()\n"
            ),
            "support/export.py": (
                "from support.models import Invoice\n\n"
                "def show():\n    return Invoice.objects.first().notes\n"
            ),
        },
    )
    (w,) = writes
    (r,) = reads
    assert w.key == stores.Key("orm", "billing.models.Invoice", frozenset({"notes"}))
    assert r.key == stores.Key("orm", "support.models.Invoice", frozenset({"notes"}))
    assert stores.match(w.key, r.key) is None


def test_rows_read_in_a_comprehension_are_store_reads(tmp_path):
    _, reads = _index(
        tmp_path,
        {
            "app/models.py": MODEL,
            "app/export.py": (
                "from app.models import Invoice\n\n"
                "def notes():\n"
                "    rows = Invoice.objects.all()\n"
                "    a = [r.notes for r in rows]\n"
                "    b = [r.notes for r in reversed(rows)]\n"
                "    c = {r.notes for r in sorted(rows, key=len)}\n"
                "    return a, b, c\n"
            ),
        },
    )
    assert [(r.line, r.key.scope) for r in sorted(reads, key=lambda r: r.line)] == [
        (5, "app.models.Invoice"),
        (6, "app.models.Invoice"),
        (7, "app.models.Invoice"),
    ]


def test_a_model_known_only_by_name_is_a_guess(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app/models.py": MODEL,
            "app/views.py": (
                "from app.models import *\n\n"
                "def make(request):\n    Invoice(notes=request.POST['memo']).save()\n"
            ),
            "app/export.py": (
                "from app.models import Invoice\n\n"
                "def show(pk):\n    return Invoice.objects.get(pk=pk).notes\n"
            ),
        },
    )
    assert [w.key.scope for w in writes] == ["?Invoice"]
    assert [r.key.scope for r in reads] == ["app.models.Invoice"]
    assert stores.match(writes[0].key, reads[0].key) == "guess"


def test_plain_and_pydantic_classes_are_not_models(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app/schemas.py": (
                "from pydantic import BaseModel, Field\n\n"
                "class Job(BaseModel):\n    command: str = Field(default='')\n"
            ),
            "app/views.py": (
                "from app.schemas import Job\n\n"
                "def make(request):\n    job = Job(command=request.POST['c'])\n"
                "    return job.command\n"
            ),
        },
    )
    assert writes == [] and reads == []


def test_match_needs_the_same_kind_scope_and_name():
    k = stores.Key
    assert stores.match(k("orm", "a.M", frozenset({"f"})), k("orm", "a.M", frozenset({"f"})))
    assert (
        stores.match(k("orm", "a.M", frozenset({"f"})), k("orm", "a.M", frozenset({"g"}))) is None
    )
    assert stores.match(k("orm", "a.M", frozenset({"f"})), k("vector", "a.M", None)) is None
    assert stores.match(k("state", None, frozenset({"c"})), k("state", "S", None)) == "guess"
    q = k("queue", "t", frozenset({"#0", "name"}))
    assert stores.match(k("queue", "t", frozenset({"#0"})), q) == "exact"
    assert stores.match(k("queue", "t", frozenset({"#1"})), q) is None


def test_store_spec_must_name_exactly_its_kinds_roles():
    with pytest.raises(ValidationError):
        stores.Store(id="x", kind="queue", reason="r", shapes={"tasks": [], "sends": []})


def test_long_name_lists_are_chunked_under_the_regex_limit():
    # Opengrep rejects a regex much past 60 KB, which a large repo's names reach.
    names = [f"field_{i:04d}_{'x' * 150}" for i in range(700)]
    key = stores.Key("orm", "app.models.M", frozenset())

    def accesses(shapes):
        return [stores.Access("a.py", 0, 1, 1, key, "django", s, n) for s in shapes for n in names]

    sinks = stores.sink_patterns(accesses(["kwarg", "attr"]))
    sources = stores.source_patterns(accesses(["attr", "call"]))
    assert len(sinks) == len(sources) == 2 * 3  # 700 names: chunks of 300, 300, 100
    for patterns in (sinks[:3], sinks[3:], sources[:3], sources[3:]):
        regexes = [p["patterns"][1]["metavariable-regex"]["regex"] for p in patterns]
        assert all(len(r) < 60_000 for r in regexes)
        assert sorted(n for r in regexes for n in r[2:-2].split("|")) == names


def test_deep_or_odd_files_are_left_out_not_a_crash(tmp_path):
    ann = '"' + "-" * 100_000 + '1"'  # a string annotation that overflows the parser
    union = '"' + " | ".join(["int"] * 3000) + '"'  # parses; too deep to walk
    writes, _ = _index(
        tmp_path,
        {
            "app/models.py": MODEL,
            "app/deep.py": "x = " + " + ".join(["1"] * 120_000) + "\n",  # RecursionError
            "app/views.py": (
                "from app.models import Invoice\n\n"
                f"def make(request, inv: {ann}, other: {union}):\n    Invoice(notes=request.POST['memo']).save()\n"
            ),
        },
    )
    assert [w.file for w in writes] == ["app/views.py"]


@pytest.mark.parametrize("newline", [b"\r", b"\r\n", b"\n"])
def test_byte_spans_hold_for_every_line_ending(tmp_path, newline):
    # ast ends a line at \r, \r\n or \n; a span computed from \n alone would point past
    # the line table for a file using \r, and crash the scan.
    lines = [b"import os", b"", b"def f(name):", b"    return os.path.join('a', name)", b""]
    (tmp_path / "m.py").write_bytes(newline.join(lines))
    mod = stores._parse(tmp_path, "m.py")
    call = next(n for n in ast.walk(mod.tree) if isinstance(n, ast.Call))
    start, end = mod.span(call)
    data = (tmp_path / "m.py").read_bytes()
    assert data[start:end] == b"os.path.join('a', name)"


def test_mcp_tool_indexes_cross_module_decorator_and_dynamic_call(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app/server.py": "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('demo')\n",
            "app/tools.py": (
                "from mcp.server.fastmcp import Context\n"
                "from app.server import mcp\n\n"
                "@mcp.tool()\n"
                "def exec_cmd(ctx: Context, cmd: str) -> str:\n"
                "    return cmd\n"
            ),
            "app/client.py": (
                "async def invoke(session, tool_name, payload):\n"
                "    await session.call_tool('exec_cmd', {'cmd': payload})\n"
                "    await session.call_tool(tool_name, arguments={'cmd': payload})\n"
            ),
        },
    )
    assert [r.key for r in reads] == [stores.Key("mcp_tool", "exec_cmd", frozenset({"#0", "cmd"}))]
    assert [w.key for w in writes] == [
        stores.Key("mcp_tool", "exec_cmd", frozenset({"cmd"})),
        stores.Key("mcp_tool", None, frozenset({"cmd"})),
    ]
    assert stores.match(writes[0].key, reads[0].key) == "exact"
    assert stores.match(writes[1].key, reads[0].key) == "guess"


@needs_engines
def test_mcp_tool_decorator_and_dynamic_tool_name_stitching(tmp_path):
    for rel, text in {
        "app/__init__.py": "",
        "app/server.py": (
            "import os\n"
            "from mcp.server.fastmcp import FastMCP\n\n"
            "mcp = FastMCP('demo')\n\n"
            "@mcp.tool()\n"
            "def exec_cmd(cmd: str) -> str:\n"
            "    os.system(cmd)\n"
            "    return 'ok'\n"
        ),
        "app/client.py": (
            "from flask import Flask, request\n\n"
            "app = Flask(__name__)\n\n"
            "@app.post('/run')\n"
            "async def run_dynamic(session, tool_name: str):\n"
            "    await session.call_tool(tool_name, {'cmd': request.form['cmd']})\n"
            "    return {'ok': True}\n"
        ),
    }.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    res = scan(tmp_path, load_rules())
    store_findings = [f for f in res.findings if f.source_kind == SourceKind.store]
    assert len(store_findings) == 1
    f = store_findings[0]
    assert f.rule == "py-command-injection.store"
    assert f.flow[0].file == "app/client.py"
    assert f.flow[-1].file == "app/server.py"
    notes = [(s.file, s.note) for s in f.flow if s.note]
    assert notes == [
        ("app/client.py", "stored in mcp-tool ?[cmd]"),
        ("app/server.py", "read back from mcp-tool exec_cmd[#0|cmd]"),
    ]
    assert [a.kind for a in f.assumptions] == ["store-key-match"]
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


def test_cache_indexes_typed_receivers_and_ignores_plain_dicts(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app/state.py": (
                "from cachetools import TTLCache\n\n"
                "session_cache = TTLCache(maxsize=128, ttl=300)\n"
                "plain_dict = {}\n"
            ),
            "app/writer.py": (
                "from django.core.cache import cache\n"
                "from app.state import plain_dict, session_cache\n\n"
                "def save(raw):\n"
                "    session_cache['blob'] = raw\n"
                "    cache.set('token', raw)\n"
                "    plain_dict['blob'] = raw\n"
            ),
            "app/reader.py": (
                "from django.core.cache import cache\n"
                "from app.state import plain_dict, session_cache\n\n"
                "def load():\n"
                "    return session_cache['blob'], cache.get('token'), plain_dict.get('blob')\n"
            ),
        },
    )
    assert [w.key for w in writes] == [
        stores.Key("cache", "app.state.session_cache", frozenset({"blob"})),
        stores.Key("cache", "django.core.cache.cache", frozenset({"token"})),
        stores.Key("dict_cache", "app.state.plain_dict", frozenset({"blob"})),
    ]
    assert [r.key for r in reads] == [
        stores.Key("cache", "app.state.session_cache", frozenset({"blob"})),
        stores.Key("cache", "django.core.cache.cache", frozenset({"token"})),
        stores.Key("dict_cache", "app.state.plain_dict", frozenset({"blob"})),
    ]


def test_cache_receiver_bound_in_one_function_is_not_one_in_another(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app/jobs.py": (
                "import redis\n"
                "import requests\n\n"
                "def save(raw):\n"
                "    r = redis.Redis()\n"
                "    r.set('job', raw)\n\n"
                "def fetch(url):\n"
                "    r = requests\n"
                "    return r.get(url)\n"
            ),
        },
    )
    assert [w.key for w in writes] == [stores.Key("cache", "redis-cache", frozenset({"job"}))]
    assert reads == []


@needs_engines
def test_cachetools_session_cache_pickle_read_is_store_taint(tmp_path):
    for rel, text in {
        "app/__init__.py": "",
        "app/cache.py": (
            "from cachetools import TTLCache\n\nsession_cache = TTLCache(maxsize=64, ttl=600)\n"
        ),
        "app/api.py": (
            "from flask import Flask, request\n"
            "from app.cache import session_cache\n\n"
            "app = Flask(__name__)\n\n"
            "@app.post('/session')\n"
            "def save_session():\n"
            "    session_cache['active'] = request.get_data()\n"
            "    return {'saved': True}\n"
        ),
        "app/worker.py": (
            "import pickle\n"
            "from flask import Flask, request\n"
            "from app.cache import session_cache\n\n"
            "app = Flask(__name__)\n\n"
            "def _load_from_cache(key: str):\n"
            "    raw = session_cache.get(key)\n"
            "    return pickle.loads(raw)\n\n"
            "@app.get('/session')\n"
            "def restore_session():\n"
            "    return _load_from_cache(request.args['key'])\n"
        ),
    }.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    res = scan(tmp_path, load_rules())
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.rule == "py-unsafe-deserialization.store"
    assert f.source_kind == SourceKind.store
    assert f.flow[0].file == "app/api.py"
    assert f.flow[-1].file == "app/worker.py"
    notes = [(s.file, s.note) for s in f.flow if s.note]
    assert notes == [
        ("app/api.py", "stored in app-cache app.cache.session_cache[active]"),
        ("app/worker.py", "read back from app-cache app.cache.session_cache[?]"),
    ]


@pytest.mark.parametrize(
    ("method", "path", "scope"),
    [
        ("post", "/api/run", "POST /api/run"),
        ("GET", "http://localhost:8000/api/items/?q=1", "GET /api/items"),
        ("PUT", "{}/api/items/{}", "PUT /api/items/{*}"),  # a TypeScript template
        ("PUT", "/api/items/{item_id}", "PUT /api/items/{*}"),  # FastAPI
        ("PUT", "/api/items/<int:item_id>", "PUT /api/items/{*}"),  # Flask
        ("PUT", "/api/items/:id", "PUT /api/items/{*}"),  # Express style
        ("GET", "/", "GET /"),
    ],
)
def test_route_scope_normalizes_origin_query_and_path_parameters(method, path, scope):
    assert stores.route_scope(method, path) == scope


def test_http_route_reads_handler_fields_under_router_prefix(tmp_path):
    specs = [s for s in stores.load_stores() if s.kind == "http_route"]
    for rel, text in {
        "app/main.py": (
            "from fastapi import FastAPI\nfrom app.routes import router\n\n"
            "app = FastAPI()\napp.include_router(router, prefix='/api')\n"
        ),
        "app/routes.py": (
            "from fastapi import APIRouter, Depends, Request\nfrom pydantic import BaseModel\n\n"
            "router = APIRouter(prefix='/items')\n\n"
            "class Body(BaseModel):\n    cmd: str\n\n"
            "@router.post('/{item_id}')\n"
            "def run(item_id: int, body: Body, request: Request, db=Depends(object)):\n"
            "    return body\n"
        ),
        "app/legacy.py": (
            "from flask import Flask, request\n\napp = Flask(__name__)\n\n"
            "@app.route('/run', methods=['POST'])\n"
            "def run():\n"
            "    return request.json['cmd'] + request.form.get('arg') + request.get_json()['x']\n"
        ),
    }.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    files = ["app/legacy.py", "app/main.py", "app/routes.py"]
    _, reads = stores.index(tmp_path, files, specs)
    flask, fastapi = "POST /run", "POST /api/items/{*}"
    assert [(r.file, r.key.scope, r.key.names, r.shape, r.name) for r in reads] == [
        ("app/legacy.py", flask, frozenset({"cmd"}), "item", "request.json"),
        ("app/legacy.py", flask, frozenset({"arg"}), "call", "get"),
        ("app/legacy.py", flask, frozenset({"x"}), "item", "request.get_json()"),
        ("app/routes.py", fastapi, frozenset({"item_id"}), "param", "item_id"),
        ("app/routes.py", fastapi, frozenset({"body", "cmd"}), "param", "body"),
    ]


def test_http_route_writes_python_requests_and_httpx_bodies(tmp_path):
    specs = [s for s in stores.load_stores() if s.kind == "http_route"]
    p = tmp_path / "client.py"
    p.write_text(
        "import httpx\nimport requests\nfrom requests import Session\n\n"
        "BASE = 'http://svc:8000'\n\n"
        "def go(cmd, item_id, body):\n"
        "    requests.post(BASE + '/api/run', json={'cmd': cmd})\n"
        "    httpx.put(f'{BASE}/api/items/{item_id}', data=body)\n"
        "    s = Session()\n"
        "    s.patch('/api/x', json={'arg': cmd})\n"
        "    with httpx.Client() as c:\n"
        "        c.post('/api/y', json={'z': cmd})\n"
        "    requests.get('/api/q', params={'q': cmd})\n"
        "    print.post('/api/no', json={'n': cmd})\n\n"
        "def other(c, cmd):\n"
        "    c.post('/api/mock', json={'m': cmd})\n\n"
        "class Api:\n"
        "    def __init__(self):\n"
        "        self.session: Session = Session()\n\n"
        "    def run(self, cmd):\n"
        "        self.session.delete('/api/s', json={'s': cmd})\n",
        encoding="utf-8",
    )
    writes, _ = stores.index(tmp_path, ["client.py"], specs)
    assert [(w.line, w.key.scope, w.key.names, w.shape, w.name) for w in writes] == [
        (8, "POST /api/run", frozenset({"cmd"}), "dict", ""),
        (9, "PUT /api/items/{*}", None, "kwarg", "data"),
        (11, "PATCH /api/x", frozenset({"arg"}), "dict", ""),
        (13, "POST /api/y", frozenset({"z"}), "dict", ""),
        (25, "DELETE /api/s", frozenset({"s"}), "dict", ""),
    ]


def test_http_route_reads_only_when_some_client_sends_a_request(tmp_path):
    specs = [s for s in stores.load_stores() if s.kind == "http_route"]
    p = tmp_path / "server.py"
    p.write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n\n"
        "@app.post('/api/run')\ndef run(cmd: str):\n    return cmd\n",
        encoding="utf-8",
    )
    ts = stores.Access(
        "web/c.ts", 0, 1, 1, stores.Key("http_route", "POST /api/run", None), "x", "prop"
    )
    assert stores.index(tmp_path, ["server.py"], specs, foreign=[]) == ([], [])
    _, reads = stores.index(tmp_path, ["server.py"], specs, foreign=[ts])
    assert [r.key.scope for r in reads] == ["POST /api/run"]


def _have_node() -> bool:
    try:
        find_node()
    except ResolverError:
        return False
    return True


needs_node = pytest.mark.skipif(not _have_node(), reason="no Node runtime (set ROWAN2_NODE)")

CROSS_SERVER = (
    "import os\n"
    "from fastapi import FastAPI\n"
    "from mcp.server.fastmcp import FastMCP\n"
    "from pydantic import BaseModel\n\n"
    "mcp = FastMCP('demo')\n"
    "app = FastAPI()\n\n"
    "class RunReq(BaseModel):\n"
    "    cmd: str\n\n"
    "@mcp.tool()\n"
    "def exec_cmd(cmd: str) -> str:\n"
    "    os.system(cmd)\n"
    "    return 'ok'\n\n"
    "@app.post('/api/run')\n"
    "def run(req: RunReq):\n"
    "    os.system(req.cmd)\n"
    "    return {'ok': True}\n"
)


def _cross_language(tmp_path: Path, call: str, kind: SourceKind | None = SourceKind.store) -> list:
    """The findings (of source `kind`, None for all) of a repo whose Express client makes
    `call` with an untrusted `cmd` against CROSS_SERVER's MCP tool and FastAPI route."""
    client = (
        'import express from "express";\n\nconst app = express();\n\n'
        'app.post("/go", async (req, res) => {\n'
        "  const cmd = req.body.cmd;\n"
        f"  {call}\n"
        '  res.send("ok");\n'
        "});\n"
    )
    files = {"app/__init__.py": "", "app/server.py": CROSS_SERVER, "web/client.ts": client}
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    res = scan(tmp_path, load_rules())
    return [f for f in res.findings if kind is None or f.source_kind == kind]


@needs_engines
@needs_node
def test_ts_call_tool_stitches_into_a_python_mcp_tool(tmp_path):
    found = _cross_language(
        tmp_path, 'await client.callTool({ name: "exec_cmd", arguments: { cmd } });'
    )
    assert len(found) == 1
    f = found[0]
    assert f.rule == "py-command-injection.store"
    assert f.evidence_tier == EvidenceTier.taint_flow
    assert (f.flow[0].file, f.flow[0].kind) == ("web/client.ts", StepKind.source)
    assert (f.flow[-1].file, f.flow[-1].line) == ("app/server.py", 14)
    assert [s.note for s in f.flow if s.note] == [
        "stored in mcp-tool exec_cmd[cmd]",
        "read back from mcp-tool exec_cmd[#0|cmd]",
    ]
    assert f.assumptions == []
    assert f.severity == Severity.critical


@needs_engines
@needs_node
def test_ts_call_tool_with_a_dynamic_name_stitches_as_a_guess(tmp_path):
    found = _cross_language(
        tmp_path, "await client.callTool({ name: req.body.tool, arguments: { cmd } });"
    )
    assert len(found) == 1
    f = found[0]
    assert next(s.note for s in f.flow if s.note) == "stored in mcp-tool ?[cmd]"
    assert [a.kind for a in f.assumptions] == ["store-key-match"]
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


@needs_engines
@needs_node
def test_ts_fetch_post_stitches_into_a_fastapi_handler(tmp_path):
    found = _cross_language(
        tmp_path,
        'await fetch("/api/run", { method: "POST", body: JSON.stringify({ cmd }) });',
        kind=None,
    )
    # The handler's parameter is already an http_input source: one finding, the one
    # whose fingerprint holds with or without the client, showing the client's flow.
    (f,) = [f for f in found if f.sink.line == 19]
    assert f.rule == "py-command-injection.http_input"
    assert f.evidence_tier == EvidenceTier.taint_flow
    assert (f.flow[0].file, f.flow[-1].file, f.flow[-1].line) == (
        "web/client.ts",
        "app/server.py",
        19,
    )
    assert [s.note for s in f.flow if s.note] == [
        "stored in http-route POST /api/run[cmd]",
        "read back from http-route POST /api/run[cmd|req]",
    ]
    assert f.assumptions == []


@needs_engines
def test_python_requests_post_stitches_into_a_fastapi_handler(tmp_path):
    client = (
        "import requests\nfrom flask import Flask, request\n\n"
        "BASE = 'http://svc:8000'\napp = Flask(__name__)\n\n"
        "@app.route('/go')\n"
        "def go():\n"
        "    cmd = request.args['cmd']\n"
        "    requests.post(BASE + '/api/run', json={'cmd': cmd})\n"
    )
    files = {"app/__init__.py": "", "app/server.py": CROSS_SERVER, "app/client.py": client}
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    found = scan(tmp_path, load_rules()).findings
    (f,) = [f for f in found if f.sink.line == 19]
    assert f.rule == "py-command-injection.http_input"
    assert (f.flow[0].file, f.flow[-1].file) == ("app/client.py", "app/server.py")
    assert [s.note for s in f.flow if s.note] == [
        "stored in http-route POST /api/run[cmd]",
        "read back from http-route POST /api/run[cmd|req]",
    ]


@needs_engines
@needs_node
@pytest.mark.parametrize(
    "call",
    [
        'await fetch("/api/run", { method: "PUT", body: JSON.stringify({ cmd }) });',
        'await fetch("/api/other", { method: "POST", body: JSON.stringify({ cmd }) });',
        'await axios.post("/api/run/x", { cmd });',
    ],
)
def test_ts_request_to_another_method_or_path_does_not_stitch(tmp_path, call):
    assert _cross_language(tmp_path, call) == []


# -- sql ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("INSERT INTO jobs (a, b) VALUES (?, ?)", ("jobs", {0: "a", 1: "b"})),
        ('insert or replace into "Jobs" (a, b) values (1, %s)', ("jobs", {0: "b"})),
        ("INSERT INTO t (a, b) VALUES (:x, lower(:y))", ("t", {"x": "a", "y": "b"})),
        ("INSERT INTO t (a, b) VALUES (%(x)s, datetime('now'))", ("t", {"x": "a"})),
        ("UPDATE t SET a = ?, b = b + 1 WHERE id = ?", ("t", {0: "a"})),
        ("UPDATE main.t SET a = :a WHERE id = :id", ("t", {"a": "a"})),
        ("INSERT INTO t (a) SELECT a FROM s", None),
        ("INSERT INTO t (a) VALUES ('fixed')", None),
        ("INSERT INTO faq (q, a) VALUES ('why?', ?)", ("faq", {0: "a"})),
        ("DELETE FROM t WHERE id = ?", None),
    ],
)
def test_sql_write_maps_each_placeholder_to_its_column(sql, expected):
    assert stores._sql_write(sql) == expected


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("SELECT id, command FROM jobs WHERE id = ?", ("jobs", ["id", "command"])),
        ("SELECT * FROM jobs", ("jobs", None)),
        ("SELECT j.cmd AS c, count(*) FROM jobs j", ("jobs", ["c", None])),
        ("SELECT a.x FROM a JOIN b ON a.id = b.id", (None, ["x"])),
        ("SELECT x FROM a, b", (None, ["x"])),
        (
            "SELECT id, (SELECT name FROM owners o WHERE o.id = j.owner) AS owner, command "
            "FROM jobs j",
            ("jobs", ["id", "owner", "command"]),
        ),
        ("SELECT EXTRACT(year FROM made) AS y FROM cars", ("cars", ["y"])),
        ("UPDATE t SET a = 1", None),
    ],
)
def test_sql_select_names_the_table_and_columns(sql, expected):
    assert stores._sql_select(sql) == expected


def test_sql_writes_and_reads_are_keyed_by_table_and_column(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "api.py": (
                "INSERT = 'INSERT INTO jobs (label, command) VALUES (?, ?)'\n\n"
                "def submit(conn, label, cmd):\n"
                "    conn.execute(INSERT, (label, cmd))\n"
                "    conn.execute(f'INSERT INTO jobs (command) VALUES ({cmd})')\n"
            ),
            "worker.py": (
                "def first(conn):\n"
                "    cur = conn.cursor().execute('SELECT label, command FROM jobs')\n"
                "    row = cur.fetchone()\n"
                "    if row is None:\n"
                "        return None\n"
                "    return row[1], row['label']\n\n"
                "def every(conn):\n"
                "    return [dict(r) for r in conn.execute('SELECT * FROM jobs').fetchall()]\n"
            ),
        },
    )
    assert {(w.file, w.key, w.shape) for w in writes} == {
        ("api.py", stores.Key("sql", "jobs", frozenset({"command"})), "list"),
        ("api.py", stores.Key("sql", "jobs", frozenset({"label"})), "list"),
    }
    assert {(r.file, r.line, r.key, r.shape) for r in reads} == {
        ("worker.py", 6, stores.Key("sql", "jobs", frozenset({"command"})), "item"),
        ("worker.py", 6, stores.Key("sql", "jobs", frozenset({"label"})), "item"),
        ("worker.py", 9, stores.Key("sql", "jobs", frozenset({"command", "label"})), "name"),
    }


def test_sql_in_a_local_name_and_a_cursor_statement_are_followed(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "notes.py": (
                "def save(conn, body, note_id):\n"
                "    sql = 'UPDATE notes SET body = %s WHERE id = %s'\n"
                "    conn.cursor().execute(sql, (body, note_id))\n\n"
                "def show(conn):\n"
                "    cur = conn.cursor()\n"
                "    cur.execute('SELECT body FROM notes')\n"
                "    return [row[0] for row in cur.fetchall()]\n\n"
                "def cleaned(conn):\n"
                "    row = conn.execute('SELECT body FROM notes').fetchone()\n"
                "    row = scrub(row)\n"
                "    return row\n"
            ),
        },
    )
    body = stores.Key("sql", "notes", frozenset({"body"}))
    assert [(w.line, w.key) for w in writes] == [(3, body)]
    assert [(r.line, r.key, r.shape) for r in reads] == [(8, body, "item")]


def test_orm_and_raw_sql_pair_by_declared_table_name(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app/models.py": (
                "from sqlalchemy import Column, String\n"
                "from sqlalchemy.orm import DeclarativeBase\n"
                "from django.db import models\n"
                "from sqlmodel import SQLModel, Field\n\n"
                "class Base(DeclarativeBase):\n    pass\n\n"
                "class Job(Base):\n"
                "    __tablename__ = 'jobs'\n"
                "    command = Column(String)\n\n"
                "class BaseJob(Base):\n"
                "    __tablename__ = 'inherited_jobs'\n"
                "    command = Column(String)\n\n"
                "class ChildJob(BaseJob):\n    pass\n\n"
                "class Audit(models.Model):\n"
                "    command = models.TextField()\n"
                "    class Meta:\n"
                "        db_table = 'audits'\n\n"
                "class Task(SQLModel, table=True):\n"
                "    command: str = Field(default='')\n\n"
                "class Untabled(Base):\n"
                "    command = Column(String)\n"
            ),
            "app/api.py": (
                "from app.models import Audit, ChildJob, Job, Task, Untabled\n\n"
                "def create(session, cmd):\n"
                "    session.add(Job(command=cmd))\n"
                "    session.add(ChildJob(command=cmd))\n"
                "    Audit(command=cmd).save()\n"
                "    session.add(Task(command=cmd))\n"
                "    session.add(Untabled(command=cmd))\n\n"
                "def raw_write(conn, cmd):\n"
                "    conn.execute('INSERT INTO jobs (command) VALUES (?)', (cmd,))\n"
            ),
            "app/worker.py": (
                "from app.models import Job\n\n"
                "def run_raw(conn):\n"
                "    r1 = conn.execute('SELECT command FROM jobs').fetchone()\n"
                "    r2 = conn.execute('SELECT * FROM jobs').fetchone()\n"
                "    r3 = conn.execute('SELECT command FROM inherited_jobs').fetchone()\n"
                "    r4 = conn.execute('SELECT command FROM audits').fetchone()\n"
                "    r5 = conn.execute('SELECT command FROM task').fetchone()\n"
                "    r6 = conn.execute('SELECT command FROM other').fetchone()\n"
                "    r7 = conn.execute('SELECT other FROM jobs').fetchone()\n"
                "    return r1['command'], dict(r2), r3['command'], r4['command'], r5['command'], r6['command'], r7['other']\n\n"
                "def run_orm(session):\n"
                "    return session.query(Job).first().command\n"
            ),
        },
    )
    orm_w = {w.key.scope: w.key for w in writes if w.key.kind == "orm"}
    sql_w = next(w.key for w in writes if w.key.kind == "sql")
    sql_r = [r.key for r in reads if r.key.kind == "sql"]
    sql_by_col = {(k.scope, k.names): k for k in sql_r}
    sql_whole = next(
        k
        for k in sql_r
        if k.scope == "jobs"
        and k.names == frozenset({"command"})
        and any(r.shape == "name" and r.key == k for r in reads)
    )
    orm_r = next(r.key for r in reads if r.key.kind == "orm")

    assert (
        stores.match(orm_w["app.models.Job"], sql_by_col[("jobs", frozenset({"command"}))])
        == "exact"
    )
    assert stores.match(orm_w["app.models.Job"], sql_whole) == "exact"
    assert (
        stores.match(
            orm_w["app.models.ChildJob"], sql_by_col[("inherited_jobs", frozenset({"command"}))]
        )
        == "exact"
    )
    assert (
        stores.match(orm_w["app.models.Audit"], sql_by_col[("audits", frozenset({"command"}))])
        == "exact"
    )
    assert (
        stores.match(orm_w["app.models.Task"], sql_by_col[("task", frozenset({"command"}))])
        == "exact"
    )
    assert stores.match(sql_w, orm_r) == "exact"

    # Negative cases: mismatched table, mismatched column, or undeclared table
    assert (
        stores.match(orm_w["app.models.Job"], sql_by_col[("other", frozenset({"command"}))]) is None
    )
    assert stores.match(orm_w["app.models.Job"], sql_by_col[("jobs", frozenset({"other"}))]) is None
    assert (
        stores.match(orm_w["app.models.Untabled"], sql_by_col[("jobs", frozenset({"command"}))])
        is None
    )
    # SELECT * with no raw SQL write on that table has names=None -> guess
    assert stores.match(orm_w["app.models.Audit"], stores.Key("sql", "audits", None)) == "guess"


def test_orm_sql_bare_model_name_is_guess_and_ambiguous_table_is_none(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "a/models.py": (
                "from sqlalchemy import Column, String\n"
                "from sqlalchemy.orm import DeclarativeBase\n"
                "class Base(DeclarativeBase):\n    pass\n"
                "class Item(Base):\n"
                "    __tablename__ = 'items_a'\n"
                "    command = Column(String)\n"
            ),
            "b/models.py": (
                "from sqlalchemy import Column, String\n"
                "from sqlalchemy.orm import DeclarativeBase\n"
                "class Base(DeclarativeBase):\n    pass\n"
                "class Item(Base):\n"
                "    __tablename__ = 'items_b'\n"
                "    command = Column(String)\n"
            ),
            "a/api.py": (
                "from a.models import *\n"
                "def save(session, cmd):\n"
                "    session.add(Item(command=cmd))\n"
            ),
            "worker.py": (
                "def read(conn):\n"
                "    row = conn.execute('SELECT command FROM items_a').fetchone()\n"
                "    return row['command']\n"
            ),
        },
    )
    orm_w = next(w.key for w in writes if w.key.kind == "orm")
    sql_r = next(r.key for r in reads if r.key.kind == "sql")
    assert orm_w.scope == "?Item"
    assert stores.match(orm_w, sql_r) is None
    # Unambiguous bare name resolves its table and matches as guess.
    bare_single = stores.Key("orm", "?Job", frozenset({"command"}), table="jobs")
    assert stores.match(bare_single, stores.Key("sql", "jobs", frozenset({"command"}))) == "guess"
    # None scope must also downgrade to guess, never exact.
    assert (
        stores.match(
            stores.Key("orm", None, frozenset({"command"}), table="jobs"),
            stores.Key("sql", "jobs", frozenset({"command"})),
        )
        == "guess"
    )


def test_sqlmodel_table_requires_sqlmodel_base_and_inherits_annotations(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app/models.py": (
                "from sqlmodel import SQLModel, Field\n\n"
                "class NotSqlModel:\n    pass\n\n"
                "class FakeTable(NotSqlModel, table=True):\n"
                "    command: str\n\n"
                "class JobBase(SQLModel):\n"
                "    command: str = Field(default='')\n\n"
                "class Job(JobBase, table=True):\n"
                "    id: int = 0\n"
            ),
            "app/api.py": (
                "from app.models import FakeTable, Job\n\n"
                "def save(session, cmd):\n"
                "    FakeTable(command=cmd)\n"
                "    session.add(Job(command=cmd))\n"
            ),
            "app/worker.py": (
                "def read(conn):\n"
                "    r1 = conn.execute('SELECT command FROM job').fetchone()\n"
                "    r2 = conn.execute('SELECT command FROM faketable').fetchone()\n"
                "    return r1['command'], r2['command']\n"
            ),
        },
    )
    orm_w = [w.key for w in writes if w.key.kind == "orm"]
    assert [(k.scope, k.table) for k in orm_w] == [("app.models.Job", "job")]
    sql_r = {r.key.scope: r.key for r in reads if r.key.kind == "sql"}
    assert stores.match(orm_w[0], sql_r["job"]) == "exact"
    assert stores.match(orm_w[0], sql_r["faketable"]) is None


def test_module_dict_cache_respects_shadowing_and_update(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app.py": (
                "PARKED = {}\n"
                "READ_ONLY = {'a': 'b'}\n\n"
                "def put(k, v):\n"
                "    PARKED[k] = v\n"
                "    PARKED.update({'x': v})\n\n"
                "def get_shadowed(k):\n"
                "    PARKED = {}\n"
                "    return PARKED.get(k)\n\n"
                "def get_real(k):\n"
                "    return PARKED.get(k), READ_ONLY.get(k)\n"
            )
        },
    )
    assert [(w.line, w.key.scope, w.shape) for w in writes] == [
        (5, "app.PARKED", "item"),
        (6, "app.PARKED", "dict"),
    ]
    assert [(r.line, r.key.scope, r.shape) for r in reads] == [(13, "app.PARKED", "call")]


def test_file_store_pairs_exact_and_dir_join_paths(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app.py": (
                "from pathlib import Path\n"
                "UPLOAD = Path('/srv/uploads')\n"
                "CACHE = '/srv/cache.txt'\n\n"
                "def save_upload(name, data):\n"
                "    (UPLOAD / name).write_text(data)\n\n"
                "def read_upload(name):\n"
                "    return (UPLOAD / name).read_text()\n\n"
                "def save_cache(data):\n"
                "    with open(CACHE, 'w') as f:\n"
                "        f.write(data)\n\n"
                "def read_cache():\n"
                "    with open(CACHE) as f:\n"
                "        return f.read()\n"
            )
        },
    )
    assert {(w.key.kind, w.key.scope, w.key.names) for w in writes} == {
        ("file", "dir:/srv/uploads", None),
        ("file", "file:/srv/cache.txt", frozenset({"*"})),
    }
    assert {(r.key.kind, r.key.scope, r.key.names) for r in reads} == {
        ("file", "dir:/srv/uploads", None),
        ("file", "file:/srv/cache.txt", frozenset({"*"})),
    }


def test_file_store_forward_order_shadowing_modes_and_middle_segments(tmp_path):
    writes, reads = _index(
        tmp_path,
        {
            "app.py": (
                "import os, pickle\n"
                "from pathlib import Path\n"
                "CACHE = '/srv/real.txt'\n\n"
                "def shadowed(CACHE, data):\n"
                "    Path(CACHE).write_text(data)\n\n"
                "def multi_seg(data):\n"
                "    p1 = os.path.join('/srv', 'uploads', 'out.txt')\n"
                "    p2 = os.path.join('/srv', 'private', 'out.txt')\n"
                "    Path(p1).write_text(data)\n"
                "    return Path(p2).read_text()\n\n"
                "def rw_plus(data):\n"
                "    with open(CACHE, 'r+') as f:\n"
                "        f.write(data)\n"
                "        return f.read()\n\n"
                "def pkl(data):\n"
                "    with open('/srv/p.pkl', 'wb') as f:\n"
                "        pickle.dump(data, f)\n"
                "    with open('/srv/p.pkl', 'rb') as f:\n"
                "        return pickle.load(f)\n"
            )
        },
    )
    w_keys = {(w.key.scope, w.key.names) for w in writes}
    r_keys = {(r.key.scope, r.key.names) for r in reads}
    assert ("dir:/srv/uploads", frozenset({"out.txt"})) in w_keys
    assert ("dir:/srv/private", frozenset({"out.txt"})) not in w_keys
    assert ("file:/srv/real.txt", frozenset({"*"})) in w_keys
    assert ("file:/srv/real.txt", frozenset({"*"})) in r_keys
    assert ("file:/srv/p.pkl", frozenset({"*"})) in w_keys
    assert ("file:/srv/p.pkl", frozenset({"*"})) in r_keys


@needs_engines
def test_scan_pairs_orm_write_with_raw_sql_read_and_skips_mismatched_table(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "models.py").write_text(
        "from sqlalchemy import Column, String\n"
        "from sqlalchemy.orm import DeclarativeBase\n\n"
        "class Base(DeclarativeBase):\n    pass\n\n"
        "class Job(Base):\n"
        "    __tablename__ = 'jobs'\n"
        "    command = Column(String)\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "api.py").write_text(
        "from flask import Flask, request\n"
        "from app.models import Job\n\n"
        "app = Flask(__name__)\n\n"
        "@app.post('/jobs')\n"
        "def create(session):\n"
        "    session.add(Job(command=request.form['cmd']))\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "worker.py").write_text(
        "import os\n\n"
        "def run(conn):\n"
        "    row = conn.execute('SELECT command FROM jobs').fetchone()\n"
        "    os.system(row['command'])\n\n"
        "def run_other(conn):\n"
        "    row = conn.execute('SELECT command FROM other_jobs').fetchone()\n"
        "    os.system(row['command'])\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules())
    assert [
        (f.rule, f.sink.file, f.sink.line, f.severity, f.assumptions) for f in result.findings
    ] == [("py-command-injection.store", "app/worker.py", 5, Severity.critical, [])]


@needs_engines
def test_scan_pairs_orm_template_write_with_jinja_env_on_self(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "models.py").write_text(
        "from sqlalchemy import Column, String\n"
        "from sqlalchemy.orm import DeclarativeBase\n\n"
        "class Base(DeclarativeBase):\n    pass\n\n"
        "class Prompt(Base):\n"
        "    __tablename__ = 'prompts'\n"
        "    template = Column(String)\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "api.py").write_text(
        "from flask import Flask, request\n"
        "from app.models import Prompt\n\n"
        "app = Flask(__name__)\n\n"
        "@app.post('/prompts')\n"
        "def create(session):\n"
        "    session.add(Prompt(template=request.form['template']))\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "service.py").write_text(
        "from jinja2 import Environment\n"
        "from jinja2.sandbox import SandboxedEnvironment\n"
        "from app.models import Prompt\n\n"
        "class PromptService:\n"
        "    def __init__(self):\n"
        "        self._jinja_env = Environment()\n"
        "    def render_unsafe(self, session, pid):\n"
        "        row = session.get(Prompt, pid)\n"
        "        return self._jinja_env.from_string(row.template).render()\n\n"
        "class SafePromptService:\n"
        "    def __init__(self):\n"
        "        self._jinja_env = SandboxedEnvironment()\n"
        "    def render_safe(self, session, pid):\n"
        "        row = session.get(Prompt, pid)\n"
        "        return self._jinja_env.from_string(row.template).render()\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules())
    ssti = [
        (f.rule, f.sink.file, f.sink.line)
        for f in result.findings
        if f.rule.startswith("py-template-injection")
    ]
    assert ssti == [("py-template-injection.store", "app/service.py", 10)]


@needs_engines
def test_second_order_clean_module_dict_skips_read_walk(tmp_path, monkeypatch):
    from rowan2 import crossfile

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "cache.py").write_text(
        "_CACHE: dict[str, str] = {}\n\n"
        "def populate():\n"
        "    _CACHE['mode'] = 'safe'\n\n"
        "def read_cmd():\n"
        "    import os\n"
        "    os.system(_CACHE['mode'])\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "api.py").write_text(
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.get('/ping')\n"
        "def ping():\n"
        "    return request.args.get('x', '')\n",
        encoding="utf-8",
    )
    pre_walks = 0
    read_walks = 0
    orig_run = crossfile._StoreWalk.run

    def spy_run(self):
        nonlocal pre_walks, read_walks
        if "store-write-precheck" in self.classes:
            pre_walks += 1
        elif self.reads:
            read_walks += 1
        return orig_run(self)

    monkeypatch.setattr(crossfile._StoreWalk, "run", spy_run)
    result = scan(tmp_path, load_rules())
    assert [f for f in result.findings if f.rule.endswith(".store")] == []
    assert pre_walks == 1
    assert read_walks == 0


@needs_engines
def test_second_order_precheck_bound_falls_back_to_read_walk(tmp_path, monkeypatch):
    from rowan2 import crossfile

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "cache.py").write_text("_ITEMS: dict[str, str] = {}\n", encoding="utf-8")
    (tmp_path / "app" / "api.py").write_text(
        "from flask import Flask, request\n"
        "from app.cache import _ITEMS\n"
        "app = Flask(__name__)\n"
        "@app.post('/save')\n"
        "def save():\n"
        "    _ITEMS['val'] = request.form['val']\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "worker.py").write_text(
        "import os\nfrom app.cache import _ITEMS\ndef run_cmd():\n    os.system(_ITEMS['val'])\n",
        encoding="utf-8",
    )
    read_walks = 0
    orig_run = crossfile._StoreWalk.run

    def spy_run(self):
        nonlocal read_walks
        if "store-write-precheck" in self.classes:
            self.bounded.add(("store-write-precheck", "call", "app/api.py", 0, 1))
            return None
        if self.reads:
            read_walks += 1
        return orig_run(self)

    monkeypatch.setattr(crossfile._StoreWalk, "run", spy_run)
    result = scan(tmp_path, load_rules())
    assert read_walks == 1
    assert ("py-command-injection.store", "app/worker.py", 4) in {
        (f.rule, f.sink.file, f.sink.line) for f in result.findings
    }
    assert result.coverage["python"].bounds_hit == 0


@needs_engines
def test_second_order_precheck_handles_model_construct_classes(tmp_path):
    from rowan2 import crossfile
    from rowan2.rules import BugClass
    from rowan2.schema import SourceKind

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "cache.py").write_text(
        "_ITEMS: dict[str, str] = {}\n"
        "def put(x):\n"
        "    _ITEMS['k'] = x\n"
        "def get_item():\n"
        "    return _ITEMS['k']\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "api.py").write_text(
        "from flask import Flask, request\n"
        "from app.cache import put\n"
        "app = Flask(__name__)\n"
        "@app.post('/save')\n"
        "def save():\n"
        "    put(request.form['val'])\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    rules = load_rules()
    no_fixtures = BugClass.model_construct(
        id="dep-test",
        language="python",
        cwe="CWE-78",
        base_severity=Severity.high,
        sink_class="command",
        source_kinds=[SourceKind.http_input, SourceKind.store],
        message="dep test",
        sinks=[],
    )
    found, _, _ = crossfile._second_order(
        tmp_path,
        rules,
        [],
        set(),
        60,
        {("app/api.py", 0, 1): {SourceKind.http_input}},
        classes=[no_fixtures],
        sites={},
    )
    assert isinstance(found, list)


@needs_engines
@needs_node
def test_second_order_ts_write_kept_when_python_kinds_empty(tmp_path):
    from rowan2 import crossfile, resolve_ts

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "server.py").write_text(CROSS_SERVER, encoding="utf-8")
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "client.ts").write_text(
        'import express from "express";\n'
        "const web = express();\n"
        'web.post("/go", async (req: any, res: any) => {\n'
        "  const cmd = req.body.cmd;\n"
        '  await client.callTool({ name: "exec_cmd", arguments: { cmd } });\n'
        '  res.send("ok");\n'
        "});\n",
        encoding="utf-8",
    )
    ts_edges, ts_tables = resolve_ts.resolve_calls(tmp_path, cache=False)
    rules = load_rules()
    found, _, _ = crossfile._second_order(
        tmp_path,
        rules,
        [],
        set(),
        60,
        kinds={},
        ts=(ts_edges, set(), ts_tables),
    )
    assert any(
        f.rule == "py-command-injection.store"
        and f.flow[0].file == "web/client.ts"
        and f.flow[-1].file == "app/server.py"
        for f in found
    )


@needs_engines
def test_second_order_write_precheck_preserves_per_class_sanitizers(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "cache.py").write_text("_ITEMS: dict[str, str] = {}\n", encoding="utf-8")
    (tmp_path / "app" / "api.py").write_text(
        "import shlex\n"
        "from flask import Flask, request\n"
        "from app.cache import _ITEMS\n"
        "app = Flask(__name__)\n"
        "@app.post('/save')\n"
        "def save():\n"
        "    _ITEMS['val'] = shlex.quote(request.form['val'])\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "worker.py").write_text(
        "import os\n"
        "from app.cache import _ITEMS\n"
        "def run_cmd():\n"
        "    os.system(_ITEMS['val'])\n"
        "def run_sql(cursor):\n"
        "    cursor.execute('SELECT * FROM t WHERE x = ' + _ITEMS['val'])\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules())
    store_rules = {(f.rule, f.sink.file, f.sink.line) for f in result.findings}
    assert ("py-command-injection.store", "app/worker.py", 4) not in store_rules
    assert ("py-sql-injection.store", "app/worker.py", 6) in store_rules
