"""rowan2.resolve_ts: call edges from the TypeScript compiler, checked against hand-read
cases under fixtures/resolve_ts/hard. Needs the Node that basedpyright brings (or
ROWAN2_NODE); without one, everything that runs the extractor skips.
"""

import json
import os
import threading
from dataclasses import astuple
from pathlib import Path

import pytest

from rowan2 import resolve_ts
from rowan2.resolve_py import CallEdge
from rowan2.resolve_ts import ResolverError, find_node, resolve_calls

FIXTURES = Path(__file__).parent / "fixtures" / "resolve_ts"


def _have_node() -> bool:
    try:
        find_node()
    except ResolverError:
        return False
    return True


needs_node = pytest.mark.skipif(not _have_node(), reason="no Node runtime (set ROWAN2_NODE)")

_cache: dict[str, tuple[list[CallEdge], dict]] = {}


def resolved(case: str) -> tuple[list[CallEdge], dict]:
    if case not in _cache:
        _cache[case] = resolve_calls(FIXTURES / case)
    return _cache[case]


def at(case: str, file: str, line: int) -> list[tuple]:
    return [
        (e.callee, e.callee_file, e.callee_line, e.how)
        for e in resolved(case)[0]
        if (e.file, e.line) == (file, line)
    ]


@needs_node
@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (8, [("lib.helpers.plain", "lib/helpers.ts", 1, "type-resolved")]),  # named import
        (9, [("lib.helpers.dflt", "lib/helpers.ts", 5, "type-resolved")]),  # default import
        (10, [("lib.helpers.arrow", "lib/helpers.ts", 9, "type-resolved")]),  # const arrow
        (11, [("lib.helpers.plain", "lib/helpers.ts", 1, "type-resolved")]),  # namespace import
        (12, [("lib.helpers.plain", "lib/helpers.ts", 1, "type-resolved")]),  # renaming re-export
        (13, [("lib.helpers.Box.constructor", "lib/helpers.ts", 12, "type-resolved")]),
        (14, [("lib.helpers.Box.get", "lib/helpers.ts", 14, "type-resolved")]),  # typed receiver
        (15, [("lib.helpers.Box.make", "lib/helpers.ts", 18, "type-resolved")]),  # static
        (16, [("lib.helpers.NoCtor.constructor", "lib/helpers.ts", 29, "type-resolved")]),
        (17, [("lib.helpers.run", "lib/helpers.ts", 34, "type-resolved")]),  # object literal
        (18, [("lib.helpers.overloaded", "lib/helpers.ts", 41, "type-resolved")]),  # the body
        (
            19,  # a union receiver gets an edge per member
            [
                ("lib.helpers.Box.ping", "lib/helpers.ts", 22, "type-resolved"),
                ("lib.helpers.Other.ping", "lib/helpers.ts", 26, "type-resolved"),
            ],
        ),
        (20, [(None, None, None, "unresolved")]),  # a callback parameter is an answer
        (21, [(None, None, None, "unresolved")]),  # `any` receiver, no such repo name
        (22, [("lib.helpers.Box.get", "lib/helpers.ts", 14, "name-match")]),  # one `get`
        (23, [(None, None, None, "unresolved")]),  # import of a missing module
        (24, [("unique.unique", "unique.ts", 1, "name-match")]),  # unresolvable alias
        (25, [(None, None, None, "unresolved")]),  # a[0](): no name to look up
        (36, [("app.App.helper", "app.ts", 40, "type-resolved")]),  # this.method()
        (46, [("app.App.constructor", "app.ts", 34, "type-resolved")]),
        (52, [("lib.helpers.plain", "lib/helpers.ts", 1, "type-resolved")]),
    ],
)
def test_hard_cases_exact(line, expected):
    assert at("hard", "app.ts", line) == expected


@needs_node
def test_callers_are_named_like_python_qualnames():
    callers = {e.caller for e in resolved("hard")[0] if e.file == "app.ts"}
    # a method, an arrow bound to a name, the default export, and an anonymous callback
    assert {"app.main", "app.App.run", "app.handle", "app.default", "app.fn@55:24"} <= callers
    # a call at module level, outside any function, is no edge
    assert not any(e.line == 55 and e.col == 20 for e in resolved("hard")[0])


@needs_node
def test_tables_carry_the_offsets_the_walk_needs():
    tables = resolved("hard")[1]
    helpers = tables["lib/helpers.ts"]
    text = (FIXTURES / "hard" / "lib" / "helpers.ts").read_bytes()
    funcs = {name: (line, params) for _, name, line, _, params in helpers["funcs"]}
    assert funcs["plain"] == (1, ["x"])
    assert funcs["constructor"] == (12, ["v"])
    # a parameter's offset points at its name
    starts = {name: start for start, _, name in helpers["params"]}
    assert text[starts["k"] : starts["k"] + 1] == b"k"
    # an arrow's expression body is its return value
    assert any(text[s:e] == b"x" and q == "lib.helpers.arrow" for s, e, q in helpers["returns"])
    # a call's span and its argument spans
    (call,) = [c for c in tables["app.ts"]["calls"] if c[2] == 13]
    app = (FIXTURES / "hard" / "app.ts").read_bytes()
    assert app[call[0] : call[1]] == b"new Box(a)"
    assert [app[s:e] for s, e in call[6]] == [b"a"]


@needs_node
def test_call_on_a_base_method_or_interface_reaches_overrides():
    fetch, logged = "impl.ShellFetcher.fetch", "impl.LoggedShell.fetch"
    save, safe = "base.Store.save", "impl.SafeStore.save"
    got = {(e.file, e.line, e.callee, e.how) for e in resolved("overrides")[0] if e.callee_file}
    assert got == {
        # r: Runner, an interface: each repo implementation, through an interface that
        # extends it too
        ("app.ts", 5, "impl.ShellRunner.run", "override"),
        ("app.ts", 5, "impl.Labelled.run", "override"),
        # f: Fetcher, an abstract method: each override
        ("app.ts", 9, fetch, "override"),
        ("app.ts", 9, logged, "override"),
        ("base.ts", 13, fetch, "override"),  # this.fetch in Fetcher
        ("base.ts", 13, logged, "override"),
        # s: ShellFetcher: only overrides below ShellFetcher
        ("app.ts", 13, fetch, "type-resolved"),
        ("app.ts", 13, logged, "override"),
        ("impl.ts", 20, fetch, "type-resolved"),
        ("impl.ts", 20, logged, "override"),
        # s: Store: SafeStore overrides save, CachedStore does not and adds nothing
        ("app.ts", 17, save, "type-resolved"),
        ("app.ts", 17, safe, "override"),
        # c: CachedStore and this in CachedStore: nothing below overrides save
        ("app.ts", 25, save, "type-resolved"),
        ("impl.ts", 32, save, "type-resolved"),
        # super.fetch names the method that runs
        ("impl.ts", 26, fetch, "type-resolved"),
        # a class with no subclass
        ("app.ts", 21, "base.Lone.go", "type-resolved"),
    }


@needs_node
def test_every_override_gets_its_edge():
    # The walk bounds a call with many (crossfile.MAX_TARGETS); the resolver drops none.
    edges, _ = resolve_calls(FIXTURES / "overrides", cache=False)
    assert [(e.callee, e.how) for e in edges if (e.file, e.line) == ("app.ts", 17)] == [
        ("base.Store.save", "type-resolved"),
        ("impl.SafeStore.save", "override"),
    ]
    # Fetcher.fetch has no body: the overrides are the only targets.
    assert {e.how for e in edges if (e.file, e.line) == ("app.ts", 9)} == {"override"}


@needs_node
def test_deterministic():
    first = resolved("hard")
    again = resolve_calls(FIXTURES / "hard", cache=False)
    assert again == first
    assert first[0] == sorted(first[0], key=lambda e: (e.file, e.line, e.col))


@needs_node
def test_non_ascii_positions_are_bytes_and_code_points(tmp_path):
    (tmp_path / "a.ts").write_text(
        'import { f } from "./b.js";\nexport function g() {\n  const s = "é€😀"; f(s);\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "b.ts").write_text("export function f(x: string) {\n  return x;\n}\n")
    edges, tables = resolve_calls(tmp_path, cache=False)
    (edge,) = [e for e in edges if e.file == "a.ts"]
    line = 'const s = "é€😀"; f(s);'
    assert (edge.line, edge.col) == (3, 2 + line.index("f(s)"))
    text = (tmp_path / "a.ts").read_bytes()
    (call,) = [c for c in tables["a.ts"]["calls"] if c[4] == "f"]
    assert text[call[0] : call[1]] == b"f(s)"


@needs_node
def test_a_new_expression_without_arguments_named_like_a_model_call(tmp_path):
    # `new run;` has no argument list; the model-call scan must not stop the extractor.
    (tmp_path / "a.ts").write_text("class run {}\nexport const r = new run;\n", encoding="utf-8")
    _, tables = resolve_calls(tmp_path, cache=False)
    assert [row[4] for row in tables["a.ts"]["tools"]] == [[]]


def test_missing_node_is_a_clear_error(monkeypatch, tmp_path):
    (tmp_path / "a.ts").write_text("export function f() {}\n")
    monkeypatch.setenv("ROWAN2_NODE", str(tmp_path / "nope"))
    with pytest.raises(ResolverError, match="ROWAN2_NODE"):
        resolve_calls(tmp_path)


def test_no_files_means_no_edges_and_no_node(monkeypatch, tmp_path):
    monkeypatch.setenv("ROWAN2_NODE", str(tmp_path / "nope"))
    (tmp_path / "a.py").write_text("x = 1\n")
    assert resolve_calls(tmp_path) == ([], {})


@needs_node
def test_extractor_failure_is_a_resolver_error(monkeypatch, tmp_path):
    (tmp_path / "a.ts").write_text("export function f() {}\n")
    monkeypatch.setenv("ROWAN2_TYPESCRIPT", str(tmp_path / "a.ts"))  # not the compiler
    with pytest.raises(ResolverError, match="exited"):
        resolve_calls(tmp_path, cache=False)


# ── Cache ─────────────────────────────────────────────────────────────────


def _dump(result: tuple[list[CallEdge], dict]) -> str:
    return repr(([astuple(e) for e in result[0]], result[1]))


class _Spy:
    def __init__(self, monkeypatch):
        self.runs = 0
        real = resolve_ts._extract

        def extract(root, files):
            self.runs += 1
            return real(root, files)

        monkeypatch.setattr(resolve_ts, "_extract", extract)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.ts").write_text('import { f } from "./b.js";\nexport function g() {\n  f();\n}\n')
    (repo / "b.ts").write_text("export function f() {}\n")
    return repo


@needs_node
def test_unchanged_repo_runs_no_extractor(monkeypatch, tmp_path):
    repo = _repo(tmp_path)
    spy = _Spy(monkeypatch)
    first = resolve_calls(repo)
    assert spy.runs == 1
    assert _dump(resolve_calls(repo)) == _dump(first)
    assert spy.runs == 1
    assert _dump(resolve_calls(repo, cache=False)) == _dump(first)
    assert spy.runs == 2


@needs_node
def test_any_changed_source_or_config_is_a_miss(monkeypatch, tmp_path):
    repo = _repo(tmp_path)
    spy = _Spy(monkeypatch)
    resolve_calls(repo)
    (repo / "b.ts").write_text("export function f(x = 1) {}\n")
    resolve_calls(repo)
    assert spy.runs == 2
    (repo / "tsconfig.json").write_text("{}")
    resolve_calls(repo)
    assert spy.runs == 3
    resolve_calls(repo)
    assert spy.runs == 3


@needs_node
def test_corrupt_cache_is_a_miss(monkeypatch, tmp_path):
    repo = _repo(tmp_path)
    spy = _Spy(monkeypatch)
    first = resolve_calls(repo)
    store = resolve_ts._store(repo)
    assert store is not None and store.is_file()
    store.write_text("{not json")
    assert _dump(resolve_calls(repo)) == _dump(first)
    assert spy.runs == 2


def test_cache_dir_is_never_inside_the_scanned_root(monkeypatch, tmp_path):
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path / "cache"))
    assert resolve_ts._store(tmp_path) is None
    assert resolve_ts._store(tmp_path / "elsewhere") is not None


def _fresh(repo: Path) -> tuple[list[CallEdge], dict]:
    """The cached answer, checked against a run with no cache."""
    cached = resolve_calls(repo)
    assert _dump(cached) == _dump(resolve_calls(repo, cache=False))
    return cached


def _paths(target: str) -> str:
    return json.dumps({"compilerOptions": {"paths": {"@lib/*": [target]}}})


@needs_node
def test_every_config_in_an_extends_chain_is_in_the_key(tmp_path):
    repo = tmp_path / "repo"
    for d in ("a", "b"):
        (repo / "src" / d).mkdir(parents=True)
        (repo / "src" / d / "util.ts").write_text("export function run(x: string) { return x; }\n")
    (repo / "src" / "main.ts").write_text(
        'import { run } from "@lib/util";\nexport function handler(q: string) { return run(q); }\n'
    )
    # tsconfig.json -> tsconfig.base.json (in the repo) -> a package config above it
    (repo / "tsconfig.json").write_text('{"extends": "./tsconfig.base.json"}')
    base = repo / "tsconfig.base.json"
    base.write_text('{"extends": "cfg/tsconfig.json"}')
    pkg = tmp_path / "node_modules" / "cfg"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text('{"name": "cfg", "version": "1.0.0"}')
    (pkg / "tsconfig.json").write_text(_paths("${configDir}/src/a/*"))
    first = _fresh(repo)
    assert any(e.callee_file == "src/a/util.ts" for e in first[0])
    (pkg / "tsconfig.json").write_text(_paths("${configDir}/src/b/*"))
    second = _fresh(repo)
    assert any(e.callee_file == "src/b/util.ts" for e in second[0])
    base.write_text(_paths("${configDir}/src/a/*"))
    assert _dump(_fresh(repo)) == _dump(first)


@needs_node
def test_type_declarations_wherever_the_compiler_finds_them_are_in_the_key(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.ts").write_text(
        'import { Box } from "pkg";\nexport function g(b: Box) {\n  b.get();\n}\n'
    )
    (repo / "b.ts").write_text("export class Real {\n  get() {}\n}\n")
    first = _fresh(repo)  # no pkg yet: a name-match guess
    pkg = tmp_path / "node_modules" / "pkg"
    pkg.mkdir(parents=True)
    (pkg / "index.d.ts").write_text("export declare class Box {\n  get(): void;\n}\n")
    second = _fresh(repo)  # a path the compiler probed and found missing now exists
    assert _dump(second) != _dump(first)
    (pkg / "index.d.ts").write_text("export type Box = any;\n")
    assert _dump(_fresh(repo)) != _dump(second)


@needs_node
@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_special_config_files_are_never_read(tmp_path):
    (tmp_path / "fifo").mkdir()
    (tmp_path / "zero").mkdir()
    fifo = _repo(tmp_path / "fifo")
    os.mkfifo(fifo / "tsconfig.json")  # reading it would block forever
    (fifo / "sub").mkdir()
    os.mkfifo(fifo / "sub" / "package.json")
    zero = _repo(tmp_path / "zero")
    (zero / "tsconfig.json").write_text('{"extends": "./zero.json"}')
    (zero / "zero.json").symlink_to("/dev/zero")  # reading it would never end
    for repo in (fifo, zero):
        done: list = []
        worker = threading.Thread(target=lambda r=repo, d=done: d.append(_fresh(r)), daemon=True)
        worker.start()
        worker.join(60)
        assert done, f"resolve_calls did not return for {repo.parent.name}"
        assert any(e.callee == "b.f" for e in done[0][0])


@needs_node
def test_variadic_rest_parameters_are_recorded_in_table(tmp_path):
    (tmp_path / "a.ts").write_text(
        "export function run(head: string, ...rest: string[]) {\n  return rest;\n}\n",
        encoding="utf-8",
    )
    _, tables = resolve_calls(tmp_path, cache=False)
    assert tables["a.ts"]["variadic"] == [["a.run", "rest"]]


@needs_node
@pytest.mark.parametrize("pkg", ["vulnlib", "@types/vulnlib"])
def test_a_call_into_a_library_declaration_is_a_library_edge(tmp_path, pkg):
    # A .d.ts declaration has no body; the call still lands in the package. (A plain
    # .js file in node_modules is not loaded by the compiler, so that call stays as it was.)
    where = tmp_path / "node_modules" / pkg
    where.mkdir(parents=True)
    (where / "package.json").write_text(json.dumps({"name": pkg, "version": "1.0.0"}))
    (where / "index.d.ts").write_text("export declare function render(s: string): string;\n")
    (tmp_path / "app.ts").write_text(
        'import { render } from "vulnlib";\nexport function f(x: string) {\n  return render(x);\n}\n'
    )
    edges, _ = resolve_calls(tmp_path, cache=False)
    assert [(e.callee, e.callee_file, e.how) for e in edges if e.line == 3] == [
        (f"{pkg}/index.render", None, "type-resolved")
    ]


@needs_node
def test_a_repo_overload_signature_still_resolves_to_nothing(tmp_path):
    (tmp_path / "a.ts").write_text(
        "export declare function ext(s: string): string;\nexport function f() {\n  return ext('x');\n}\n"
    )
    edges, _ = resolve_calls(tmp_path, cache=False)
    assert [(e.callee, e.how) for e in edges if e.line == 3] == [(None, "unresolved")]


@needs_node
def test_store_writes_are_each_field_of_a_call_tool_or_request_body(tmp_path):
    (tmp_path / "a.ts").write_text(
        "export async function f(client, x, tool, data) {\n"
        '  await client.callTool({ name: "exec_cmd", arguments: { cmd: x } });\n'
        "  await client.callTool({ name: tool, arguments: data });\n"
        '  await fetch(`/api/items/${x}`, { method: "put", body: JSON.stringify({ x }) });\n'
        '  await fetch("/api/raw", { method: "POST", body: data });\n'
        '  await axios.post("/api/run", data);\n'
        '  await fetch("/api/ping");\n'
        "  await client.callTool({ name: `t_${x}`, arguments: { cmd: x } });\n"
        '  await fetch(`${x}`, { method: "POST", body: data });\n'
        "}\n"
    )
    _, tables = resolve_calls(tmp_path, cache=False)
    text = (tmp_path / "a.ts").read_bytes()
    rows = [
        (line, kind, scope, names, shape, name, text[start:end].decode())
        for start, end, line, kind, scope, names, shape, name in tables["a.ts"]["stores"]
    ]
    assert rows == [
        (2, "mcp_tool", "exec_cmd", ["cmd"], "prop", "cmd", "x"),
        (3, "mcp_tool", None, None, "prop", "arguments", "data"),
        (4, "http_route", "PUT /api/items/{}", ["x"], "prop", "x", "x"),
        (5, "http_route", "POST /api/raw", None, "prop", "body", "data"),
        (6, "http_route", "POST /api/run", None, "arg", "post#1", "data"),
        (8, "mcp_tool", None, ["cmd"], "prop", "cmd", "x"),
    ]


@pytest.mark.skipif(os.name == "nt", reason="process groups are POSIX")
def test_timeout_survives_eperm_from_killpg(tmp_path, monkeypatch):
    # Issue #93: macOS answers EPERM for a group whose members are all zombies.
    stuck = tmp_path / "node"
    stuck.write_text("#!/bin/sh\nexec sleep 60\n")
    stuck.chmod(0o755)
    monkeypatch.setattr(resolve_ts, "find_node", lambda: stuck)
    monkeypatch.setattr(resolve_ts, "find_typescript", lambda: tmp_path)
    monkeypatch.setattr(resolve_ts, "TIMEOUT", 0.5)
    real = os.killpg

    def killpg(pid, sig):
        real(pid, sig)
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "killpg", killpg)
    with pytest.raises(resolve_ts.ResolverError, match="no answer"):
        resolve_ts._run({})


def test_ts_rows_rejects_malformed_tables():
    assert resolve_ts._ts_rows({"objects": [], "fn_fields": []})
    assert not resolve_ts._ts_rows({})
    assert not resolve_ts._ts_rows({"objects": [[1, 2, [["k", 1, "bad"]]]], "fn_fields": []})
    assert not resolve_ts._ts_rows(
        {"objects": [], "fn_fields": [["q", [], [["p", 1, [], True, [], []]], []]]}
    )
    assert not resolve_ts._ts_rows(
        {"objects": [], "fn_fields": [["q", [], [], [[1, 2, "x", [], [["v", [1]]]]]]]}
    )
