"""Tests for the cross-file layer (rowan2.crossfile) through rowan2.scan.

Each case under fixtures/crossfile/ is scanned as its own repo. A vulnerable case
marks each expected sink line with `# expect: <source_kind>`; a case without
markers must stay clean. Run with ROWAN2_PYRIGHT pointing at a
basedpyright-langserver; without one (or without Opengrep) everything skips.
"""

import json
import re
import shutil
import subprocess
import sys
from functools import cache
from pathlib import Path

import pytest

from rowan2 import crossfile, opengrep
from rowan2.resolve_py import LangserverError, find_langserver
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import FlowStep, ScanResult, Severity, StepKind, to_canonical_json

FIXTURES = Path(__file__).parent / "fixtures" / "crossfile"
EXPECT = re.compile(r"#\s*expect:\s*(\w+)")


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


def _got(result: ScanResult) -> set[tuple[str, int, str]]:
    return {(f.sink.file, f.sink.line, f.source_kind.value) for f in result.findings}


def _files(finding) -> list[str]:
    """The files a finding's flow passes through, in order, without repeats."""
    out: list[str] = []
    for step in finding.flow:
        if not out or out[-1] != step.file:
            out.append(step.file)
    return out


@needs_engines
@pytest.mark.parametrize(
    "case",
    [
        "two_hop",
        "pass_through",
        "sanitizer_in_middle",
        "name_match",
        "recursion",
        "same_file",
        "self_shift",
        "helper_drops_argument",
        "db_lookup",
        "asked_together",
        "sink_in_helper_args",
        "lookup_result",
        "override",
        "enclosing_import_name",
        "fields",
        "fields_attacks",
        "protocol_dispatch",
        "protocol_dispatch_safe",
        "registry_dispatch",
        "registry_dispatch_safe",
        "runners",
        "nested_return",
    ],
)
def test_case_finds_exactly_the_marked_sinks(case):
    assert _got(_scan(case)) == _expected(case)


@needs_engines
@pytest.mark.parametrize("case", sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()))
def test_resolving_on_demand_finds_the_same_flows(case, monkeypatch):
    """A scan resolves only the calls the walks follow; the flows found and the calls
    counted unresolved are those of a scan with every call resolved."""
    got = _scan(case)
    monkeypatch.setattr(crossfile, "demand", lambda _r, _s, resolver, *_: (resolver.all(), None))
    whole = scan(FIXTURES / case, load_rules())
    assert got.findings == whole.findings
    assert got.coverage["python"] == whole.coverage["python"]


@needs_engines
def test_two_hop_flow_walks_source_to_sink_through_both_calls():
    (f,) = _scan("two_hop").findings
    assert f.rule == "py-command-injection.tool_param"
    assert _files(f) == ["tools.py", "service.py", "shell.py"]
    assert f.flow[0].kind == StepKind.source
    assert f.flow[-1].kind == StepKind.sink
    assert all(s.kind == StepKind.propagate for s in f.flow[1:-1])
    # the call-site step and the callee's parameter step for each hop
    assert ("tools.py", 9) in [(s.file, s.line) for s in f.flow]
    assert ("service.py", 5) in [(s.file, s.line) for s in f.flow]
    assert ("shell.py", 4) in [(s.file, s.line) for s in f.flow]
    assert f.assumptions == []
    assert f.severity == Severity.critical


@needs_engines
def test_pass_through_return_value_counts_as_tainted():
    (f,) = _scan("pass_through").findings
    # into the helper through its argument, back out through its return
    assert _files(f) == ["app.py", "runner.py", "fmt.py", "runner.py"]
    assert [s.note for s in f.flow if s.note] == [
        "argument to runner.ping",
        "argument to fmt.build_command",
        "returned by fmt.build_command",
    ]


@needs_engines
def test_name_match_edge_adds_an_assumption_and_lowers_severity():
    (f,) = _scan("name_match").findings
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [("name-match-call", "app.py", 7)]
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


@needs_engines
def test_call_through_a_base_class_reaches_the_override_with_an_assumption():
    (f,) = _scan("override").findings
    assert _files(f) == ["app.py", "clients/base.py", "clients/shell.py"]
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [
        ("override-call", "clients/base.py", 6)
    ]
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


@needs_engines
def test_a_bound_hit_only_on_an_override_path_is_not_a_gap(monkeypatch):
    """Override edges are tried on top of the resolver's own answers; where the walk
    stops on a path only they lead to, nothing it followed before was cut short."""
    monkeypatch.setattr(crossfile, "MAX_ROUNDS", 0)
    assert scan(FIXTURES / "override", load_rules()).coverage["python"].bounds_hit == 0
    assert scan(FIXTURES / "two_hop", load_rules()).coverage["python"].bounds_hit > 0


@needs_engines
def test_recursion_terminates_with_one_finding():
    result = _scan("recursion")
    assert len(result.findings) == 1
    assert _files(result.findings[0]) == ["app.py", "ping.py", "pong.py"]


@needs_engines
def test_cross_file_scan_is_byte_identical_across_runs():
    rules = load_rules()
    first = to_canonical_json(scan(FIXTURES / "two_hop", rules))
    second = to_canonical_json(scan(FIXTURES / "two_hop", rules))
    assert first == second


@needs_engines
def test_rescan_reuses_saved_opengrep_answers(monkeypatch):
    rules = load_rules()
    cold = to_canonical_json(scan(FIXTURES / "two_hop", rules))

    def no_run(*args):
        raise AssertionError("Opengrep ran for a saved answer")

    real, real_infile = crossfile._run_opengrep, opengrep._run
    monkeypatch.setattr(crossfile, "_run_opengrep", no_run)
    monkeypatch.setattr(opengrep, "_run", no_run)
    assert to_canonical_json(scan(FIXTURES / "two_hop", rules)) == cold
    # Without the cache the runs happen, with the same result.
    monkeypatch.setattr(crossfile, "_run_opengrep", real)
    monkeypatch.setattr(opengrep, "_run", real_infile)
    assert to_canonical_json(scan(FIXTURES / "two_hop", rules, cache=False)) == cold


@needs_engines
def test_a_cross_file_run_that_times_out_is_counted(monkeypatch):
    # Issue #121: on a slower host one run over most of the repo hit the time limit,
    # its whole round was dropped, and the scan looked like a clean one.
    assert _scan("two_hop").coverage["python"].runs_timed_out == 0
    monkeypatch.setattr(crossfile, "_run_opengrep", lambda *args: None)
    got = scan(FIXTURES / "two_hop", load_rules(), cache=False)
    assert got.findings == []
    assert got.coverage["python"].runs_timed_out > 0


def test_timeouts_go_to_one_language_each():
    # One walk covers TypeScript and JavaScript: its count goes to the first with files,
    # so the counts add up to the runs; a language with no files gets none.
    from rowan2.scan import _with_timeouts
    from rowan2.schema import LanguageCoverage, hash_inputs

    def cov(parsed):
        return LanguageCoverage(
            files_parsed=parsed, files_failed=0, calls_unresolved=0, bounds_hit=0
        )

    def result(**langs):
        return ScanResult(
            engine_version="t", rules_version="r", input_hash=hash_inputs([]), coverage=langs
        )

    timed = {"typescript": 1, "python": 2, "go": 3}
    both = _with_timeouts(result(typescript=cov(1), javascript=cov(1), python=cov(1)), timed)
    got = {lang: c.runs_timed_out for lang, c in both.coverage.items()}
    assert got == {"typescript": 1, "javascript": 0, "python": 2}
    js_only = _with_timeouts(result(typescript=cov(0), javascript=cov(2)), {"typescript": 1})
    assert js_only.coverage["javascript"].runs_timed_out == 1
    assert js_only.coverage["typescript"].runs_timed_out == 0


@needs_engines
def test_rescan_after_an_edit_reruns_only_the_edited_file(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES / "two_hop", repo)
    rules = load_rules()
    scan(repo, rules)
    service = next(p for p in sorted(repo.glob("*.py")))
    service.write_text(service.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")

    ran: list[list[str]] = []
    real = crossfile._run_opengrep

    def recording(binary, root, files, text, timeout):
        ran.append(list(files))
        return real(binary, root, files, text, timeout)

    monkeypatch.setattr(crossfile, "_run_opengrep", recording)
    warm = to_canonical_json(scan(repo, rules))
    assert ran and all(files == [service.name] for files in ran), ran
    monkeypatch.setattr(crossfile, "_run_opengrep", real)
    assert warm == to_canonical_json(scan(repo, rules, cache=False))


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_saved_in_file_runs_replay_coverage_gaps(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.py").write_text("import os\n\n\ndef f(x):\n    os.system(x)\n")
    (repo / "bad.py").write_text("def f(:\n    pass\n")  # Opengrep reports a parse error
    (repo / "big.py").write_text("x = 1\n" * (opengrep.MAX_TARGET_BYTES // 6 + 1))
    rules = load_rules()
    cold = opengrep.scan(repo, rules, cache=True)
    assert {"bad.py", "big.py"} <= set(cold.coverage["python"].failed_files)
    assert cold.coverage["python"].bounds_hit >= 1  # big.py: over the size bound

    calls = []
    real = opengrep._run

    def counting(*args):
        calls.append(args)
        return real(*args)

    monkeypatch.setattr(opengrep, "_run", counting)
    assert to_canonical_json(opengrep.scan(repo, rules, cache=True)) == to_canonical_json(cold)
    assert calls == []
    # A corrupt answer is a miss: Opengrep runs again, with the same result.
    (store,) = (tmp_path / "rowan2-cache").glob("opengrep-infile-*.json")
    data = json.loads(store.read_text())
    for part in data["answers"].values():
        part["errors"] = [{"path": 1, "type": None}]
    store.write_text(json.dumps(data))
    assert to_canonical_json(opengrep.scan(repo, rules, cache=True)) == to_canonical_json(cold)
    assert len(calls) == 1
    store.write_text("not json")
    assert to_canonical_json(opengrep.scan(repo, rules, cache=True)) == to_canonical_json(cold)
    assert len(calls) == 2
    # Without the cache every run happens.
    opengrep.scan(repo, rules)
    assert len(calls) == 3


def test_saved_answers_are_keyed_by_file_content(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("y = 1\n", encoding="utf-8")
    answers = crossfile.Answers(tmp_path, tmp_path / "store.jsonl")

    def key(store, rules="rules", files=("a.py",)):
        return store.file_keys(sys.executable, list(files), rules)["a.py"]

    before = key(answers)
    assert before == key(crossfile.Answers(tmp_path, tmp_path / "s"))
    assert before != key(answers, "other rules")
    # A file's key is its own: the other files in the run do not change it.
    assert before == key(crossfile.Answers(tmp_path, tmp_path / "s"), files=("a.py", "b.py"))
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")
    assert before != key(crossfile.Answers(tmp_path, tmp_path / "s"))
    # A round trip through the store gives the same answer back.
    step = FlowStep(file="a.py", line=1, column=1, snippet="x", kind=StepKind.source)
    answer = ([crossfile._Hit("c", ("a.py", 0, 1), ("a.py", 2, 3), (step,))], {})
    answers.put(before, answer)
    answers.save()
    assert crossfile.Answers(tmp_path, tmp_path / "store.jsonl").get(before) == answer


def test_lines_are_counted_as_the_resolvers_count_them(tmp_path):
    # str.splitlines also ends a line at \f, \v, \x1c-\x1e and \x85; Python does not.
    (tmp_path / "a.py").write_bytes(b"# a\x0cb\x0bc\r\ndef f(x):\n    run_it(x)\n")
    (tmp_path / "a.ts").write_text("// a\fb\u2028c\nrunIt(x);\n", encoding="utf-8")
    lines = crossfile._Lines(tmp_path)
    assert lines("a.py", 3) == "    run_it(x)"
    assert lines("a.ts", 3) == "runIt(x);"


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_missing_resolver_is_a_coverage_gap(monkeypatch):
    monkeypatch.setenv("ROWAN2_PYRIGHT", "/nonexistent/basedpyright-langserver")
    result = scan(FIXTURES / "two_hop", load_rules())
    assert result.findings == []
    # Every call counts as unresolved: tools.py 2, service.py 1, shell.py 1.
    assert result.coverage["python"].calls_unresolved == 4


def _bare_walk(monkeypatch, root: Path, language: str = "python") -> crossfile._Walk:
    monkeypatch.setattr(opengrep, "locate_opengrep", lambda: ("opengrep", ""))
    return crossfile._Walk(root, load_rules(), [], set(), 60, language=language)


def test_rules_keep_only_names_written_in_their_files(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text("x = svc.run_job(arg)  # é\n", encoding="utf-8")
    (tmp_path / "b.ts").write_text("this.#priv(a$b);\n", encoding="utf-8")
    assert {"svc", "run_job", "arg"} <= _bare_walk(monkeypatch, tmp_path).present(["a.py"])
    ts = _bare_walk(monkeypatch, tmp_path, "typescript")
    assert {"#priv", "priv", "a$b"} <= ts.present(["b.ts"])


def test_a_walk_over_no_files_runs_no_opengrep(tmp_path, monkeypatch):
    walk = _bare_walk(monkeypatch, tmp_path)
    # Opengrep given no files scans the whole directory instead.
    monkeypatch.setattr(crossfile, "_run", lambda *a: pytest.fail("Opengrep ran"))
    walk.walk([], real=True)
    assert walk.out == {}


def test_opengrep_runs_split_the_file_list_under_the_argv_budget(tmp_path, monkeypatch):
    # Thousands of long paths in one command line fail with E2BIG.
    files = [f"{'d' * 40}/m{i}.py" for i in range(30)]
    batches = []

    def run(binary, rules_file, root, batch, timeout, jobs):
        batches.append(batch)
        hit = {"path": batch[0], "start": {"offset": 0}, "end": {"offset": 1}}
        return {"results": [{**hit, "extra": {"metadata": {"rowan_kind": "http_input"}}}]}

    monkeypatch.setattr(opengrep, "ARGV_BYTES", 200)
    monkeypatch.setattr(opengrep, "_run", run)
    _, kinds = crossfile._run("opengrep", tmp_path, files, [], 60)
    assert len(batches) > 1
    assert all(sum(len(f) + 1 for f in b) <= 200 for b in batches)
    assert [f for b in batches for f in b] == files
    assert sorted(path for path, _, _ in kinds) == sorted(b[0] for b in batches)

    def slow(binary, rules_file, root, batch, timeout, jobs):
        if len(batches) > 1:
            raise subprocess.TimeoutExpired("opengrep", timeout)
        batches.append(batch)
        return {"results": []}

    batches.clear()
    monkeypatch.setattr(opengrep, "_run", slow)
    assert crossfile._run("opengrep", tmp_path, files, [], 60) is None  # a late batch timed out


def test_deep_or_odd_files_are_left_out_not_a_crash(tmp_path):
    deep = "x = " + " + ".join(["1"] * 120_000) + "\n"  # ast.parse: RecursionError
    (tmp_path / "deep.py").write_text(deep, encoding="utf-8")
    (tmp_path / "chain.py").write_text("x = f()" + "()" * 400 + "\n", encoding="utf-8")
    (tmp_path / "zero.py").symlink_to("/dev/zero")  # reading it would never end
    for rel in ["deep.py", "chain.py", "zero.py"]:
        assert crossfile._index(tmp_path, rel).calls == {}
    assert crossfile.count_calls(tmp_path, ["deep.py", "chain.py", "zero.py"]) == 0


def test_index_counts_lines_the_way_python_does(tmp_path):
    # ast ends a line at \r\n, \r or \n (not \f); offsets and call keys must agree.
    # Three lone CRs used to put ast's lines past _index's and crash with IndexError.
    source = b"# a\r# b\r# c\rimport os\r\n\fdef f(x):\n    os.system(x)\n"
    (tmp_path / "cr.py").write_bytes(source)
    index = crossfile._index(tmp_path, "cr.py")
    ((span, call),) = index.calls.items()
    assert source[span[0] : span[1]] == b"os.system(x)"
    assert call.key == (6, 7)  # tokenizer line of `system`, character column
    assert index.funcs["cr.f"].line == 5
    ((start, end, _),) = index.spans
    assert source[start:end].startswith(b"def f(x):")


def test_classmethod_binding_and_go_pointer_field_mutation(tmp_path):
    from rowan2 import resolve_go

    (tmp_path / "cls.py").write_text(
        "class Runner:\n"
        "    @classmethod\n"
        "    def run(cls, cmd, flag):\n"
        "        return cmd\n\n"
        "def caller(x, y):\n"
        "    Runner.run(x, y)\n",
        encoding="utf-8",
    )
    f = crossfile._index(tmp_path, "cls.py")
    fn = f.funcs["cls.Runner.run"]
    call = next(iter(f.calls.values()))
    assert fn.static is True
    assert fn.positional == ["cmd", "flag"]
    assert crossfile._bind(fn, call, "cmd") == call.args[0]
    assert crossfile._bind(fn, call, "flag") == call.args[1]

    (tmp_path / "go.mod").write_text("module example.com/m\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "main.go").write_text(
        "package m\n\n"
        "type Box struct{ Safe *int }\n\n"
        "func target(x int) int { return x }\n\n"
        "func mutate(b *Box) int {\n"
        "\t*b.Safe = 1\n"
        "\treturn (target)(*b.Safe)\n"
        "}\n",
        encoding="utf-8",
    )
    edges, _ = resolve_go.resolve_calls(tmp_path, cache=False)
    assert any(e.callee == "example.com/m.target" for e in edges)
    fields = resolve_go.Fields(tmp_path, "main.go")
    func = fields.tree().named_children[3]
    uses = fields.uses(func, "b")
    assert "Safe" in uses.writes


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_cross_module_mcp_and_pydantic_ai_sources(tmp_path):
    (tmp_path / "srv.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "from pydantic_ai import Agent\n\n"
        'mcp = FastMCP("x")\n'
        'agent = Agent("openai:gpt-4o")\n'
        "other = object()\n",
        encoding="utf-8",
    )
    (tmp_path / "tools.py").write_text(
        "import os\n"
        "from mcp.server.fastmcp import Context\n"
        "from pydantic_ai import RunContext\n"
        "from srv import agent, mcp, other\n\n"
        "@mcp.tool()\n"
        "def run_mcp(cmd: str, ctx: Context):\n"
        "    os.system(cmd)\n"
        "    os.system(str(ctx))\n\n"
        "@agent.tool\n"
        "def run_agent_tool(ctx: RunContext[int], cmd: str):\n"
        "    os.system(cmd)\n"
        "    os.system(str(ctx))\n\n"
        "def run_agent_output(prompt: str):\n"
        "    res = agent.run_sync(prompt)\n"
        "    os.system(res.output)\n\n"
        "@other.tool()\n"
        "def not_a_tool(cmd: str):\n"
        "    os.system(cmd)\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    found = {(f.rule, f.sink.file, f.sink.line) for f in result.findings}
    assert ("py-command-injection.tool_param", "tools.py", 8) in found
    assert ("py-command-injection.tool_param", "tools.py", 13) in found
    assert ("py-command-injection.llm_output", "tools.py", 18) in found
    # Context / RunContext parameters and unrelated @other.tool() decorators do not fire
    assert not any(line in (9, 14, 22) for _, _, line in found)


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_indirect_mcp_tool_registrations(tmp_path):
    (tmp_path / "srv.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "from variants import register_variants\n\n"
        'mcp = FastMCP("kicad")\n'
        "other = object()\n\n"
        "def export_same_file(output_path: str):\n"
        '    return open(output_path, "w").write("x")\n\n'
        "mcp.tool()(export_same_file)\n\n"
        "def direct_same_file(output_path: str):\n"
        '    return open(output_path, "w").write("x")\n\n'
        "def not_mcp_tool(output_path: str):\n"
        '    return open(output_path, "w").write("x")\n\n'
        "mcp.tool(direct_same_file)\n"
        "other.tool()(not_mcp_tool)\n"
        "register_variants(mcp)\n",
        encoding="utf-8",
    )
    (tmp_path / "variants.py").write_text(
        "def export_variant(output_path: str):\n"
        '    return open(output_path, "w").write("x")\n\n'
        "def register_variants(mcp):\n"
        '    mcp.tool(name="variant_export")(export_variant)\n',
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    by_sink = {
        (f.rule, f.sink.file, f.sink.line): f
        for f in result.findings
        if f.rule == "py-path-traversal.tool_param"
    }
    assert ("py-path-traversal.tool_param", "srv.py", 8) in by_sink
    assert ("py-path-traversal.tool_param", "srv.py", 13) in by_sink
    assert ("py-path-traversal.tool_param", "variants.py", 2) in by_sink
    assert ("py-path-traversal.tool_param", "srv.py", 16) not in by_sink
    assert by_sink[("py-path-traversal.tool_param", "variants.py", 2)].entries[0].tool == (
        "variant_export"
    )
    assert by_sink[("py-path-traversal.tool_param", "srv.py", 8)].entries[0].tool == (
        "export_same_file"
    )
    assert by_sink[("py-path-traversal.tool_param", "srv.py", 13)].entries[0].tool == (
        "direct_same_file"
    )


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_mcp_registration_scope_shadowing_inline_and_staticmethod(tmp_path):
    (tmp_path / "cases.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n\n"
        'mcp = FastMCP("srv")\n'
        "other = object()\n\n"
        "def register_nested(server: FastMCP):\n"
        '    @server.tool(name="nested_served")\n'
        "    def inner_tool(path: str):\n"
        "        return open(path).read()\n\n"
        "@other.tool()\n"
        "def param_is_not_decorator_scope(other: FastMCP, path: str):\n"
        "    return open(path).read()\n\n"
        "def reassigned_local(path: str):\n"
        "    return open(path).read()\n\n"
        "def shadowed_mod(path: str):\n"
        "    return open(path).read()\n\n"
        "def param_reassigned_fn(path: str):\n"
        "    return open(path).read()\n\n"
        "def inline_fn(path: str):\n"
        "    return open(path).read()\n\n"
        "def direct_alias_fn(path: str):\n"
        "    return open(path).read()\n\n"
        "def static_fn(path: str):\n"
        "    return open(path).read()\n\n"
        "def setup():\n"
        '    s = FastMCP("tmp")\n'
        "    s = object()\n"
        "    s.tool()(reassigned_local)\n"
        "    mcp = object()\n"
        "    mcp.tool()(shadowed_mod)\n\n"
        "def reg_reassigned(s):\n"
        "    s = object()\n"
        "    s.tool()(param_reassigned_fn)\n\n"
        "reg_reassigned(mcp)\n"
        'FastMCP("inline").tool()(inline_fn)\n'
        'mcp.tool(direct_alias_fn, name="direct_alias")\n\n'
        "class Registrar:\n"
        "    @staticmethod\n"
        "    def register(server):\n"
        "        server.tool()(static_fn)\n\n"
        "    def run(self):\n"
        "        self.register(mcp)\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    by_line = {
        f.sink.line: f
        for f in result.findings
        if f.rule == "py-path-traversal.tool_param" and f.sink.file == "cases.py"
    }
    # Expected TPs: inner_tool (9), inline_fn (25), direct_alias_fn (28), static_fn (31)
    assert {9, 25, 28, 31} == set(by_line)
    assert by_line[9].entries[0].kind == "mcp"
    assert by_line[9].entries[0].tool == "nested_served"
    assert by_line[28].entries[0].tool == "direct_alias"


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_fastapi_body_model_imported_from_another_module(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "schemas.py").write_text(
        "from pydantic import BaseModel\n\n"
        "class Recipe(BaseModel):\n"
        "    name: str\n"
        "    count: int = 0\n\n"
        "class Child(Recipe):\n"
        "    note: str\n\n"
        "class Plain:\n"
        "    name: str\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "api.py").write_text(
        "from .schemas import Recipe as Shared\n", encoding="utf-8"
    )
    (tmp_path / "app" / "routes.py").write_text(
        "import os\n"
        "from fastapi import APIRouter, Depends\n"
        "from .api import Shared\n"
        "from .schemas import Child, Plain, Recipe\n\n"
        "router = APIRouter()\n\n"
        '@router.post("/a")\n'
        "async def a(body: Recipe):\n"
        "    os.system(body.name)\n\n"
        '@router.post("/b")\n'
        "def b(body: Child | None):\n"
        "    os.system(body.note)\n\n"
        '@router.post("/c")\n'
        "def c(body: Recipe):\n"
        "    os.system(str(body.count))\n\n"
        '@router.post("/d")\n'
        "def d(body: Plain):\n"
        "    os.system(body.name)\n\n"
        '@router.post("/e")\n'
        "def e(body: Recipe = Depends(Recipe)):\n"
        "    os.system(body.name)\n\n"
        "def f(body: Recipe):\n"
        "    os.system(body.name)\n\n"
        '@router.post("/g")\n'
        "def g(body: Shared):\n"
        "    os.system(body.name)\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    found = {(f.rule, f.sink.file, f.sink.line) for f in result.findings}
    # a, b (a subclass) and g (re-exported) only: not an int field, a plain class,
    # an injected Depends argument or a function that is no route
    assert found == {
        ("py-command-injection.http_input", "app/routes.py", 10),
        ("py-command-injection.http_input", "app/routes.py", 14),
        ("py-command-injection.http_input", "app/routes.py", 33),
    }


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_template_safe_filter_makes_a_render_value_a_sink(tmp_path):
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "page.html").write_text(
        "<h1>{{ title }}</h1>\n"
        "<div>{{ card | safe }}</div>\n"
        "{% for h in hits %}<li>{{ h|safe }}</li>{% endfor %}\n"
        "{% autoescape false %}<p>{{ raw }}</p>{% endautoescape %}\n"
        '{% include "part.html" %}\n',
        encoding="utf-8",
    )
    (tmp_path / "templates" / "part.html").write_text("{{ note.text|safe }}\n", encoding="utf-8")
    (tmp_path / "templates" / "plain.html").write_text("{{ card }}\n", encoding="utf-8")
    (tmp_path / "views.py").write_text(
        "from flask import Flask, render_template, request\n\n"
        "app = Flask(__name__)\n\n"
        '@app.route("/a")\n'
        "def a():\n"
        '    return render_template("page.html", card=request.args["c"])\n\n'
        '@app.route("/b")\n'
        "def b():\n"
        '    return render_template("page.html", title=request.args["t"])\n\n'
        '@app.route("/c")\n'
        "def c():\n"
        '    return render_template("plain.html", card=request.args["c"])\n\n'
        '@app.route("/d")\n'
        "def d():\n"
        '    return render_template("page.html", hits=[request.args["h"]])\n\n'
        '@app.route("/e")\n'
        "def e():\n"
        '    return render_template("page.html", note=request.args["n"])\n\n'
        '@app.route("/f")\n'
        "def f():\n"
        '    return render_template("page.html", raw=request.args["r"])\n',
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "from fastapi import FastAPI, Request\n"
        "from fastapi.templating import Jinja2Templates\n\n"
        "app = FastAPI()\n"
        'templates = Jinja2Templates(directory="templates")\n\n'
        '@app.get("/g")\n'
        "def g(request: Request, q: str):\n"
        '    return templates.TemplateResponse(request, "page.html", {"request": request, "card": q})\n\n'
        '@app.get("/h")\n'
        "def h(request: Request, q: str):\n"
        '    return templates.TemplateResponse(request, "page.html", {"request": request, "title": q})\n',
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    found = {(f.rule, f.sink.file, f.sink.line) for f in result.findings}
    # |safe on card, a loop over hits, an autoescape-false block and an included
    # template's note; not an escaped title or a template without |safe
    assert found == {
        ("py-xss.http_input", "views.py", 7),
        ("py-xss.http_input", "views.py", 19),
        ("py-xss.http_input", "views.py", 23),
        ("py-xss.http_input", "views.py", 27),
        ("py-xss.http_input", "api.py", 9),
    }


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_model_tool_call_through_a_dispatch_table_reaches_the_tool(tmp_path):
    (tmp_path / "tools.py").write_text(
        "import os\n\n"
        "def calc(expr):\n"
        "    return str(eval(expr))\n\n"
        "def shell(cmd):\n"
        "    return os.popen(cmd).read()\n\n"
        'TOOLS = {"calc": calc, "shell": shell}\n',
        encoding="utf-8",
    )
    (tmp_path / "agent.py").write_text(
        "import json\n"
        "from openai import OpenAI\n"
        "from tools import TOOLS\n\n"
        "client = OpenAI()\n\n"
        "def loop(messages):\n"
        '    resp = client.chat.completions.create(model="m", messages=messages)\n'
        "    for call in resp.choices[0].message.tool_calls:\n"
        "        fn = TOOLS.get(call.function.name)\n"
        "        fn(**json.loads(call.function.arguments))\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    found = {
        (f.rule, f.sink.file, f.sink.line, tuple((a.kind, a.file, a.line) for a in f.assumptions))
        for f in result.findings
    }
    assert found == {
        ("py-code-execution.llm_output", "tools.py", 4, (("dispatch-call", "agent.py", 11),)),
        ("py-command-injection.llm_output", "tools.py", 7, (("dispatch-call", "agent.py", 11),)),
    }


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_library_method_sharing_a_repo_method_name_still_passes_taint(tmp_path):
    """`await archive.read()` on a FastAPI UploadFile is the library's read, whatever
    the repo names its own methods. FastAPI is not installed where the resolver runs,
    so the call is unresolved, and only the annotation says whose method it is."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "__init__.py").write_text("", encoding="utf-8")
    (app / "probes.py").write_text(
        "class Probe:\n    def read(self, sample: dict) -> dict:\n        return {'n': len(sample)}\n",
        encoding="utf-8",
    )
    (app / "schemas.py").write_text(
        "from pydantic import BaseModel\n\nclass ProbeBody(BaseModel):\n    sample: dict\n",
        encoding="utf-8",
    )
    (app / "shell.py").write_text(
        "import os\n\ndef run(data):\n    os.system(data)\n", encoding="utf-8"
    )
    (app / "routes.py").write_text(
        "from fastapi import APIRouter, UploadFile\n"
        "from .probes import Probe\n"
        "from .schemas import ProbeBody\n"
        "from .shell import run\n\n"
        "router = APIRouter()\n"
        "head = Probe()\n\n"
        '@router.post("/probe")\n'
        "def probe(body: ProbeBody):\n"
        "    return head.read(body.sample)\n\n"
        '@router.post("/upload")\n'
        "async def upload(archive: UploadFile):\n"
        "    run(await archive.read())\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    found = {(f.rule, f.sink.file, f.sink.line) for f in result.findings}
    assert ("py-command-injection.http_input", "app/shell.py", 4) in found


def test_opaque_calls_reads_the_annotation_of_an_unresolved_receiver(tmp_path):
    """The rule by itself, with hand-made edges: it does not depend on which libraries
    the resolver can see. The scan root is the package folder itself."""
    root = tmp_path / "pkg"
    root.mkdir()
    (root / "probes.py").write_text(
        "class Probe:\n    def read(self, sample):\n        return sample\n"
        "    def load(self, name):\n        return name\n",
        encoding="utf-8",
    )
    (root / "routes.py").write_text(
        "from typing import Annotated\n"
        "from fastapi import File, UploadFile\n"
        "from pkg.probes import Probe\n\n"
        "def probe(head: Probe, body):\n"
        "    head.read(body)\n"
        "    head.load(body)\n\n"
        "async def upload(archive: Annotated[UploadFile | None, File()], odd: Annotated[()]):\n"
        "    await archive.read()\n\n"
        "def other(store: Probe):\n"
        "    store.load()\n",
        encoding="utf-8",
    )

    def edge(line, col, callee, how):
        file = "probes.py" if callee else None
        return crossfile.CallEdge("routes.f", "routes.py", line, col, callee, file, 2, how)

    edges = [
        edge(6, 9, "probes.Probe.read", "type-resolved"),
        edge(7, 9, "probes.Probe.load", "type-resolved"),
        edge(10, 18, None, "unresolved"),  # archive.read(): a library class's method
        edge(13, 10, None, "unresolved"),  # store.load(): the repo's own class
    ]
    assert crossfile.opaque_calls(root, edges, load_rules()) == {"load"}


def test_opaque_calls_reads_a_library_module_receiver(tmp_path):
    """`ollama.chat(...)` is the library's chat although the repo has a function by
    that name: the receiver is a module imported from outside the repo. A parameter
    that shadows the import says nothing."""
    (tmp_path / "helper.py").write_text(
        "def chat(text):\n    return text\n\ndef embed(text):\n    return text\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import ollama\n"
        "import helper\n\n"
        "def ask(q):\n"
        "    helper.chat(q)\n"
        "    helper.embed(q)\n"
        "    return ollama.chat(model='m', messages=[q])\n\n"
        "def other(ollama, q):\n"
        "    return ollama.embed(q)\n",
        encoding="utf-8",
    )

    def edge(line, col, callee, how):
        file = "helper.py" if callee else None
        return crossfile.CallEdge("app.f", "app.py", line, col, callee, file, 1, how)

    edges = [
        edge(5, 11, "helper.chat", "type-resolved"),
        edge(6, 11, "helper.embed", "type-resolved"),
        edge(7, 18, None, "unresolved"),  # ollama.chat(): the library module's
        edge(10, 18, None, "unresolved"),  # ollama.embed() on a parameter of that name
    ]
    assert crossfile.opaque_calls(tmp_path, edges, load_rules()) == {"embed"}


def test_opaque_calls_tracks_locals_from_library_calls(tmp_path):
    """Locals bound from external library calls, context managers, or subscripts
    still carry an external receiver so colliding method names stay non-opaque,
    while a local bound to a repo class keeps its method opaque."""
    (tmp_path / "helper.py").write_text(
        "class Helper:\n"
        "    def goto(self, url):\n        return url\n"
        "    def find(self, q):\n        return q\n"
        "    def keep(self, x):\n        return x\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from playwright.sync_api import sync_playwright\n"
        "import pymongo\n"
        "from helper import Helper\n\n"
        "def run(url, q):\n"
        "    helper = Helper()\n"
        "    helper.goto(url)\n"
        "    helper.find(q)\n"
        "    helper.keep(q)\n"
        "    with sync_playwright() as p:\n"
        "        browser = p.chromium.launch()\n"
        "        page = browser.new_page()\n"
        "        page.goto(url)\n"
        '    coll = pymongo.MongoClient()["db"]["users"]\n'
        "    coll.find(q)\n",
        encoding="utf-8",
    )

    def edge(line, col, callee, how, callee_line=2):
        file = "helper.py" if callee else None
        return crossfile.CallEdge("app.f", "app.py", line, col, callee, file, callee_line, how)

    edges = [
        edge(7, 11, "helper.Helper.goto", "type-resolved", 2),
        edge(8, 11, "helper.Helper.find", "type-resolved", 4),
        edge(9, 11, "helper.Helper.keep", "type-resolved", 6),
        edge(13, 13, None, "unresolved"),  # page.goto(url)
        edge(15, 9, None, "unresolved"),  # coll.find(q)
    ]
    assert crossfile.opaque_calls(tmp_path, edges, load_rules()) == {"keep"}


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_fastapi_query_parameter_model_is_a_source(tmp_path):
    """FastAPI binds `Annotated[Model, Query()]` from the query string (its documented
    query parameter models), from this file or another. A model under Depends is
    injected, not input."""
    (tmp_path / "schemas.py").write_text(
        "from pydantic import BaseModel\n\nclass Filter(BaseModel):\n    name: str\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "import os\n"
        "from typing import Annotated\n"
        "from fastapi import APIRouter, Depends, Query\n"
        "from pydantic import BaseModel\n"
        "from schemas import Filter\n\n"
        "router = APIRouter()\n\n"
        "class Local(BaseModel):\n"
        "    name: str\n\n"
        '@router.get("/a")\n'
        "def a(q: Annotated[Filter, Query()]):\n"
        "    os.system(q.name)\n\n"
        '@router.get("/b")\n'
        "def b(q: Annotated[Local, Query()]):\n"
        "    os.system(q.name)\n\n"
        '@router.get("/c")\n'
        "def c(q: Annotated[Filter, Depends(Filter)]):\n"
        "    os.system(q.name)\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    found = {(f.rule, f.sink.file, f.sink.line) for f in result.findings}
    assert ("py-command-injection.http_input", "routes.py", 14) in found
    assert ("py-command-injection.http_input", "routes.py", 18) in found
    assert not any(line == 22 for _, _, line in found)


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_template_safe_filter_covers_every_value_in_the_expression(tmp_path):
    """`{{ highlight(row.name, q)|safe }}` prints q raw as well as row. The helper's
    name, a filter's name, a keyword argument's name and a quoted word are not values."""
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "search.html").write_text(
        "{% for row in rows %}<li>{{ highlight(row.name, q)|safe }}</li>{% endfor %}\n"
        "<p>{{ label|default('mode', boolean=flag)|safe }}</p>\n",
        encoding="utf-8",
    )
    (tmp_path / "views.py").write_text(
        "from flask import Flask, render_template, request\n\n"
        "app = Flask(__name__)\n\n"
        '@app.route("/q")\n'
        "def q():\n"
        '    return render_template("search.html", rows=[], q=request.args["q"])\n\n'
        '@app.route("/flag")\n'
        "def flag():\n"
        '    return render_template("search.html", rows=[], flag=request.args["f"])\n\n'
        '@app.route("/names")\n'
        "def names():\n"
        "    v = request.args['v']\n"
        '    return render_template("search.html", highlight=v, default=v, mode=v, boolean=v)\n',
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    found = {(f.rule, f.sink.file, f.sink.line) for f in result.findings}
    assert found == {("py-xss.http_input", "views.py", 7), ("py-xss.http_input", "views.py", 11)}


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_value_that_begins_or_ends_with_a_parenthesis_is_followed(tmp_path):
    """Opengrep's trace location leaves out a parenthesis an expression begins or ends
    with, so `(x or "").strip()` came back as `x or "").strip()` and matched no return
    value or argument."""
    (tmp_path / "clean.py").write_text(
        "import os\n\n"
        "def tidy(x):\n"
        '    return (x or "").strip()\n\n'
        "def pad(x, n):\n"
        '    return "-" * (n) + (x)\n\n'
        "def run(cmd):\n"
        "    os.system(cmd)\n\n"
        "def relay(x):\n"
        '    run((x or "").strip())\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import os\n"
        "from flask import Flask, request\n\n"
        "from clean import pad, relay, tidy\n\n"
        "app = Flask(__name__)\n\n"
        '@app.route("/a")\n'
        "def a():\n"
        '    os.system(tidy(request.args["q"]))\n'
        '    return "ok"\n\n'
        '@app.route("/b")\n'
        "def b():\n"
        '    os.system(pad(request.args["q"], 2))\n'
        '    return "ok"\n\n'
        '@app.route("/c")\n'
        "def c():\n"
        '    relay(request.args["q"])\n'
        '    return "ok"\n',
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    found = {(f.rule, f.sink.file, f.sink.line) for f in result.findings}
    assert found == {
        ("py-command-injection.http_input", "app.py", 10),
        ("py-command-injection.http_input", "app.py", 15),
        ("py-command-injection.http_input", "clean.py", 10),
    }


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_a_value_put_into_a_container_taints_the_container(tmp_path):
    """`parts.append(x)` puts x in parts, in one function and through a helper in
    another file. A value appended to some other list does not taint this one."""
    (tmp_path / "build.py").write_text(
        "def words(x):\n    parts = ['echo']\n    parts.append(x)\n    return parts\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import os\n"
        "from flask import Flask, request\n\n"
        "from build import words\n\n"
        "app = Flask(__name__)\n\n"
        '@app.route("/append")\n'
        "def via_append():\n"
        "    parts = []\n"
        '    parts.append(request.args["cmd"])\n'
        '    os.system(" ".join(parts))\n'
        '    return "ok"\n\n'
        '@app.route("/extend")\n'
        "def via_extend():\n"
        "    buf = bytearray()\n"
        "    buf.extend(request.get_data())\n"
        "    os.system(bytes(buf).decode())\n"
        '    return "ok"\n\n'
        '@app.route("/helper")\n'
        "def via_helper():\n"
        '    os.system(" ".join(words(request.args["cmd"])))\n'
        '    return "ok"\n\n'
        '@app.route("/other")\n'
        "def other_list():\n"
        "    seen, parts = [], ['ls']\n"
        '    seen.append(request.args["cmd"])\n'
        '    os.system(" ".join(parts))\n'
        '    return "ok"\n\n'
        '@app.route("/dict")\n'
        "def via_dict():\n"
        "    a, b, c = {}, {}, {}\n"
        "    a.update(request.args)\n"
        '    b.update(cmd=request.args["cmd"])\n'
        '    c.setdefault("cmd", request.args["cmd"])\n'
        '    os.system(a["cmd"])\n'
        '    os.system(b["cmd"])\n'
        '    os.system(c["cmd"])\n'
        '    return "ok"\n\n'
        '@app.route("/deque")\n'
        "def via_deque():\n"
        "    from collections import deque\n"
        "    a, b, c = deque(), deque(), []\n"
        '    a.appendleft(request.args["cmd"])\n'
        '    b.extendleft([request.args["cmd"]])\n'
        '    c.insert(0, request.args["cmd"])\n'
        "    os.system(a[0])\n"
        "    os.system(b[0])\n"
        "    os.system(c[0])\n"
        '    return "ok"\n',
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    found = {(f.rule, f.sink.file, f.sink.line) for f in result.findings}
    sinks = (12, 19, 24, 40, 41, 42, 52, 53, 54)
    assert found == {("py-command-injection.http_input", "app.py", line) for line in sinks}


def test_trace_span_gives_back_only_a_missing_parenthesis(tmp_path):
    """Spans as Opengrep's trace gives them: a clipped one is made whole, and one
    that is already an expression is left alone whatever its comments, quotes or
    neighbours look like."""
    py = (
        'a = (x or "").strip()\n'
        'b = "-" * (n)\n'
        "c = run(build(base,  # the user's dir\n"
        "              name))\n"
        'd = run(f("""don\'t""", x))\n'
        "e = run((x))\n"
    )
    ts = "const a = (x || '').trim()\n"
    (tmp_path / "m.py").write_text(py, encoding="utf-8")
    (tmp_path / "m.ts").write_text(ts, encoding="utf-8")

    def span(path, raw):
        text = py if path == "m.py" else ts
        at = text.index(raw)
        loc = {"path": path, "start": {"offset": at}, "end": {"offset": at + len(raw)}}
        _, start, end = crossfile._trace_span(tmp_path, loc, {}, {})
        return text[start:end]

    assert span("m.py", 'x or "").strip()') == '(x or "").strip()'
    assert span("m.py", '"-" * (n') == '"-" * (n)'
    whole = "build(base,  # the user's dir\n              name)"
    assert span("m.py", whole) == whole
    assert span("m.py", 'f("""don\'t""", x)') == 'f("""don\'t""", x)'
    assert span("m.py", "x))") == "x))"  # no expression either way: left as given
    assert span("m.ts", "x || '').trim()") == "x || '').trim()"  # Python only


def test_a_failed_opengrep_run_is_a_lost_run_not_a_failed_scan(tmp_path, monkeypatch):
    # On a busy 8 GB host, opengrep exited 0 with no usable output partway through a
    # cross-file walk, and the whole scan was thrown away. Like a timeout, it drops
    # only that run.
    def failed(*args):
        raise opengrep.OpengrepRunError("opengrep exited 0: no result")

    monkeypatch.setattr(opengrep, "_run", failed)
    assert crossfile._run("opengrep", tmp_path, ["a.py"], [], 60) is None

    def rejected(*args):
        raise opengrep.OpengrepError("opengrep rejected the rules: bad rule")

    monkeypatch.setattr(opengrep, "_run", rejected)
    with pytest.raises(opengrep.OpengrepError):
        crossfile._run("opengrep", tmp_path, ["a.py"], [], 60)


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_round0_sink_routing_skips_classes_and_files_without_sinks(tmp_path, monkeypatch):
    from rowan2 import scan as scan_mod

    (tmp_path / "app.py").write_text(
        "import flask\n"
        "from helper import run_cmd\n"
        "app = flask.Flask(__name__)\n"
        "@app.route('/r')\n"
        "def route():\n"
        "    cmd = flask.request.args.get('cmd')\n"
        "    return run_cmd(cmd)\n",
        encoding="utf-8",
    )
    (tmp_path / "helper.py").write_text(
        "import subprocess\ndef run_cmd(cmd):\n    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "clean.py").write_text(
        "def add(a, b):\n    return a + b\n",
        encoding="utf-8",
    )

    real_run = crossfile._run
    seen_rules: list[tuple[list[str], list[str]]] = []

    def spy_run(binary, root, files, rules, timeout, jobs=1):
        seen_rules.append((list(files), [r["id"] for r in rules]))
        return real_run(binary, root, files, rules, timeout, jobs)

    monkeypatch.setattr(crossfile, "_run", spy_run)
    res = scan_mod.scan(tmp_path, load_rules(), cache=False)
    assert any(f.rule == "py-command-injection.http_input" for f in res.findings)
    assert any(any(rid.startswith("xf-has-sink.") for rid in rids) for _, rids in seen_rules)
    round0_taint_ids = [rid for _, rids in seen_rules for rid in rids if rid.startswith("xf-sink-")]
    assert round0_taint_ids
    assert all(
        "py-xxe" not in rid and "py-sql-injection" not in rid and "py-nosql-injection" not in rid
        for rid in round0_taint_ids
    )


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_step_omits_src_rule_for_files_without_real_sources(tmp_path, monkeypatch):
    from rowan2 import scan as scan_mod

    (tmp_path / "a.py").write_text(
        "import flask\n"
        "from b import relay\n"
        "app = flask.Flask(__name__)\n"
        "@app.route('/r')\n"
        "def route():\n"
        "    cmd = flask.request.args.get('cmd')\n"
        "    return relay(cmd)\n",
        encoding="utf-8",
    )
    (tmp_path / "b.py").write_text(
        "from c import run_cmd\ndef relay(val):\n    return run_cmd(val)\n",
        encoding="utf-8",
    )
    (tmp_path / "c.py").write_text(
        "import subprocess\ndef run_cmd(cmd):\n    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )

    real_run = crossfile._run
    b_only_rules: list[str] = []

    def spy_run(binary, root, files, rules, timeout, jobs=1):
        if list(files) == ["b.py"]:
            b_only_rules.extend(r["id"] for r in rules)
        return real_run(binary, root, files, rules, timeout, jobs)

    monkeypatch.setattr(crossfile, "_run", spy_run)
    res = scan_mod.scan(tmp_path, load_rules(), cache=False)
    assert any(f.rule == "py-command-injection.http_input" for f in res.findings)
    assert b_only_rules
    assert all(not rid.startswith("xf-flow") or "-src." not in rid for rid in b_only_rules)


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_cross_file_python_nested_callback_in_unresolved_runner(tmp_path):
    (tmp_path / "worker.py").write_text(
        "import subprocess\n\ndef run_cmd(cmd: str):\n    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import flask\n"
        "from worker import run_cmd\n\n"
        "app = flask.Flask(__name__)\n\n"
        '@app.route("/run")\n'
        "def run():\n"
        '    cmd = flask.request.args.get("cmd")\n'
        "    def _work():\n"
        "        return run_cmd(cmd)\n"
        "    return external_async_runner(_work)\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    assert any(
        f.rule == "py-command-injection.http_input"
        and f.sink.file == "worker.py"
        and f.sink.line == 4
        for f in res.findings
    )


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_three_deep_return_chain_is_followed(tmp_path):
    (tmp_path / "client.py").write_text(
        'import flask\n\ndef fetch_reply():\n    return flask.request.args["q"]\n',
        encoding="utf-8",
    )
    (tmp_path / "chat.py").write_text(
        "from client import fetch_reply\n\ndef chat():\n    return fetch_reply()\n",
        encoding="utf-8",
    )
    (tmp_path / "agent.py").write_text(
        "from chat import chat\n\ndef run_agent():\n    return chat()\n",
        encoding="utf-8",
    )
    (tmp_path / "view.py").write_text(
        "import os\n"
        "import flask\n"
        "from agent import run_agent\n\n"
        "app = flask.Flask(__name__)\n\n"
        '@app.get("/ask")\n'
        "def ask():\n"
        "    out = run_agent()\n"
        "    os.system(out)\n"
        '    return "ok"\n',
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    assert any(
        f.rule == "py-command-injection.http_input"
        and f.sink.file == "view.py"
        and f.sink.line == 10
        for f in res.findings
    )
    assert res.coverage["python"].bounds_hit == 0


@needs_engines
def test_multihop_async_sql_wrapper_from_mcp_tool(tmp_path):
    """Issue #110: f-string SQL built from an MCP tool arg passing through
    multiple async wrapper helpers reaches conn.execute / conn.fetch."""
    (tmp_path / "db.py").write_text(
        "async def _execute_query_async(conn, query: str):\n"
        "    async with conn.cursor() as cur:\n"
        "        await cur.execute(query)\n"
        "    return await conn.fetch(query)\n\n"
        "async def _execute_query_with_catalog_async(conn, catalog: str, query: str):\n"
        "    return await _execute_query_async(conn, query)\n\n"
        "async def get_table_comment_async(conn, db_name: str, table_name: str):\n"
        "    q = f\"SELECT * FROM information_schema.tables WHERE TABLE_SCHEMA = '{db_name}' AND TABLE_NAME = '{table_name}'\"\n"
        '    return await _execute_query_with_catalog_async(conn, "main", q)\n',
        encoding="utf-8",
    )
    (tmp_path / "server.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "from db import get_table_comment_async\n\n"
        'mcp = FastMCP("demo")\n\n'
        "@mcp.tool()\n"
        "async def get_table_comment(db_name: str, table_name: str, conn):\n"
        "    return await get_table_comment_async(conn, db_name, table_name)\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    sinks = {
        (f.rule, f.sink.file, f.sink.line)
        for f in res.findings
        if f.rule == "py-sql-injection.tool_param"
    }
    assert ("py-sql-injection.tool_param", "db.py", 3) in sinks
    assert ("py-sql-injection.tool_param", "db.py", 4) in sinks


@needs_engines
def test_injected_callable_attribute_reaches_shell_sink(tmp_path):
    """Issue #111: GitHandler stores an injected shell runner on self.execute
    and forwards a Flask query parameter into subprocess.run(shell=True)."""
    (tmp_path / "git_handler.py").write_text(
        "from typing import Callable\n"
        "class GitHandler:\n"
        "    def __init__(self, execute_shell_fn: Callable, cwd: str):\n"
        "        self.execute = execute_shell_fn\n"
        "        self.cwd = cwd\n"
        "    def diff(self, file_path: str):\n"
        "        return self.execute(f'git diff {file_path}', self.cwd)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import subprocess\n"
        "from flask import Flask, request\n"
        "from git_handler import GitHandler\n"
        "app = Flask(__name__)\n"
        "class Service:\n"
        "    def _execute_shell(self, cmd: str, cwd: str):\n"
        "        return subprocess.run(cmd, shell=True, cwd=cwd)\n"
        "    def run_diff(self, path: str):\n"
        "        handler = GitHandler(execute_shell_fn=self._execute_shell, cwd='/repo')\n"
        "        return handler.diff(path)\n"
        "@app.get('/api/git/diff')\n"
        "def get_diff():\n"
        "    return Service().run_diff(request.args['path'])\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    matches = [
        f
        for f in res.findings
        if f.rule == "py-command-injection.http_input"
        and f.sink.file == "app.py"
        and f.sink.line == 7
    ]
    assert matches, f"expected command injection at app.py:7, got {res.findings}"
    assert any(a.kind == "dispatch-call" for f in matches for a in f.assumptions)


@needs_engines
@pytest.mark.parametrize("kind", ["abc", "protocol"])
def test_wide_abstract_and_protocol_calls_count_in_bounds_hit(tmp_path, kind):
    """Issue #21: abstract/Protocol calls past MAX_TARGETS count once in
    bounds_hit with zero unresolved calls when their result reaches a sink."""
    if kind == "abc":
        header = (
            "import os\nfrom abc import ABC, abstractmethod\n"
            "from flask import Flask, request\napp = Flask(__name__)\n"
            "class Base(ABC):\n"
            "    @abstractmethod\n"
            "    def run(self, x: str) -> str:\n        ...\n"
            "    @abstractmethod\n"
            "    def id(self) -> str:\n        ...\n"
        )
        sub_decl = "class Sub{i}(Base):"
    else:
        header = (
            "import os\nfrom typing import Protocol\n"
            "from flask import Flask, request\napp = Flask(__name__)\n"
            "class Base(Protocol):\n"
            "    def run(self, x: str) -> str:\n        ...\n"
            "    def id(self) -> str:\n        ...\n"
        )
        sub_decl = "class Sub{i}:"
    subs = "\n".join(
        f"{sub_decl.format(i=i)}\n"
        "    def run(self, x: str) -> str:\n        return x\n"
        f"    def id(self) -> str:\n        return '{i}'\n"
        for i in range(crossfile.MAX_TARGETS + 2)
    )
    (tmp_path / "app.py").write_text(
        header
        + subs
        + "@app.get('/q')\n"
        + "def handle(b: Base):\n"
        + "    y = b.run(request.args['q'])\n"
        + "    os.system(y)\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    cov = res.coverage["python"]
    assert cov.bounds_hit == 1
    assert cov.calls_unresolved == 0


@needs_engines
@pytest.mark.parametrize("n_llm", [3, 12])
def test_wide_abstract_self_call_samples_source_bearing_overrides(tmp_path, n_llm):
    """Issue #97: a self.submit_prompt() call past MAX_TARGETS still records
    bounds_hit == 1 while sampling source-bearing overrides so llm_output
    reaches exec()."""
    (tmp_path / "base.py").write_text(
        "from abc import ABC, abstractmethod\n"
        "class VannaBase(ABC):\n"
        "    @abstractmethod\n"
        "    def submit_prompt(self, prompt: str) -> str:\n"
        "        ...\n"
        "    def generate_plotly_code(self, q: str) -> str:\n"
        "        return self.submit_prompt(q)\n"
        "    def ask(self, q: str):\n"
        "        code = self.generate_plotly_code(q)\n"
        "        exec(code)\n",
        encoding="utf-8",
    )
    subs = ["import openai\nfrom base import VannaBase\n"]
    for i in range(12):
        if i < n_llm:
            subs.append(
                f"class LLM{i}(VannaBase):\n"
                "    def submit_prompt(self, prompt: str) -> str:\n"
                "        resp = openai.chat.completions.create(model='gpt-4o', messages=[{'role':'user','content':prompt}])\n"
                "        return resp.choices[0].message.content\n"
            )
        else:
            subs.append(
                f"class Inert{i}(VannaBase):\n"
                "    def submit_prompt(self, prompt: str) -> str:\n"
                "        return 'fixed'\n"
            )
    (tmp_path / "llms.py").write_text("\n".join(subs), encoding="utf-8")
    res = scan(tmp_path, load_rules(), cache=False)
    assert any(
        f.rule == "py-code-execution.llm_output" and f.sink.file == "base.py" and f.sink.line == 10
        for f in res.findings
    ), f"expected llm_output at base.py:10, got {res.findings}"
    assert res.coverage["python"].bounds_hit == 1


@needs_engines
def test_dynamic_command_dispatch_reaches_path_traversal(tmp_path):
    """Issue #95: HTTP command_args flowing through getattr(ext, cmd_name),
    fn = getattr(self, cmd_name), and self.commands[cmd_name] reach open()."""
    (tmp_path / "ext.py").write_text(
        "import os\n"
        "BASE = '/srv/work'\n"
        "class Extension:\n"
        "    def read_file(self, filename: str):\n"
        "        return open(os.path.join(BASE, filename)).read()\n"
        "class Runner:\n"
        "    def __init__(self):\n"
        "        self.commands = {'read': self.read_local}\n"
        "    def read_local(self, filename: str):\n"
        "        return open(os.path.join(BASE, filename)).read()\n"
        "    def via_table(self, cmd: str, args: dict):\n"
        "        return self.commands[cmd](**args)\n"
        "    def via_self_getattr(self, cmd: str, args: dict):\n"
        "        fn = getattr(self, cmd)\n"
        "        return fn(**args)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from flask import Flask, request\n"
        "from ext import Extension, Runner\n"
        "app = Flask(__name__)\n"
        "@app.post('/cmd/getattr')\n"
        "def cmd_getattr():\n"
        "    body = request.get_json()\n"
        "    ext = Extension()\n"
        "    return getattr(ext, body['command_name'])(**body['command_args'])\n"
        "@app.post('/cmd/table')\n"
        "def cmd_table():\n"
        "    body = request.get_json()\n"
        "    return Runner().via_table(body['command_name'], body['command_args'])\n"
        "@app.post('/cmd/self')\n"
        "def cmd_self():\n"
        "    body = request.get_json()\n"
        "    return Runner().via_self_getattr(body['command_name'], body['command_args'])\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    sinks = {
        (f.rule, f.sink.file, f.sink.line)
        for f in res.findings
        if f.rule == "py-path-traversal.http_input"
    }
    assert ("py-path-traversal.http_input", "ext.py", 5) in sinks
    assert ("py-path-traversal.http_input", "ext.py", 10) in sinks
    assert any(a.kind == "dispatch-call" for f in res.findings for a in f.assumptions)


@needs_engines
def test_dynamic_getattr_reverse_source_reaches_sink_without_injected_map(tmp_path):
    """Regression for Wave 11 P1: demand-driven calls_to() follows dynamic
    getattr() into a source-bearing method even when injected_map is empty."""
    (tmp_path / "ext.py").write_text(
        "import openai\n"
        "class Extension:\n"
        "    def fetch_llm(self, prompt: str) -> str:\n"
        "        resp = openai.chat.completions.create(model='gpt-4o', messages=[{'role':'user','content':prompt}])\n"
        "        return resp.choices[0].message.content\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from ext import Extension\n"
        "def run_cmd(name: str, prompt: str):\n"
        "    ext = Extension()\n"
        "    out = getattr(ext, name)(prompt)\n"
        "    exec(out)\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    assert any(
        f.rule == "py-code-execution.llm_output" and f.sink.file == "app.py" and f.sink.line == 5
        for f in res.findings
    ), f"expected llm_output at app.py:5, got {res.findings}"
