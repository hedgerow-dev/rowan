"""The cross-file layer on Go (rowan2.crossfile through rowan2.scan, edges from
rowan2.resolve_go).

Each case under fixtures/crossfile_go/ is scanned as its own repo. A vulnerable case
marks each expected sink line with `// expect: <source_kind>`; a case without markers
must stay clean. The scan tests skip without Opengrep; the resolver tests need only
tree-sitter-go, a core dependency.
"""

import os
import re
import sys
from functools import cache
from pathlib import Path

import pytest

from rowan2 import mcp_server, opengrep, resolve_go
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import ScanResult, Severity, to_canonical_json

FIXTURES = Path(__file__).parent / "fixtures" / "crossfile_go"
EXPECT = re.compile(r"//\s*expect:\s*(\w+)")
CASES = [
    "two_package",
    "variadic_returns",
    "struct_method",
    "iface_fanout",
    "safe_twin",
    "lookup_result",
    "multi_returns",
    "struct_fields",
    "reply_url",
]

needs_opengrep = pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")


@cache
def _scan(case: str) -> ScanResult:
    return scan(FIXTURES / case, load_rules())


def _expected(case: str) -> set[tuple[str, int, str]]:
    marks = set()
    for f in sorted((FIXTURES / case).rglob("*.go")):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = EXPECT.search(line)
            if m:
                marks.add((f.relative_to(FIXTURES / case).as_posix(), n, m.group(1)))
    return marks


def _got(result: ScanResult) -> set[tuple[str, int, str]]:
    return {(f.sink.file, f.sink.line, f.source_kind.value) for f in result.findings}


def _notes(finding) -> list[str]:
    return [s.note for s in finding.flow if s.note]


@needs_opengrep
@pytest.mark.parametrize("case", [*CASES, "name_match"])
def test_case_finds_exactly_the_marked_sinks(case):
    assert _got(_scan(case)) == _expected(case)


@needs_opengrep
def test_two_package_chain_crosses_the_package_import():
    by_line = {f.flow[0].line: f for f in _scan("two_package").findings}
    ping, trace = by_line[15], by_line[26]  # a query parameter, a decoded JSON body
    assert ping.rule == "go-command-injection.http_input"
    assert [s.file for s in (ping.flow[0], ping.flow[-1])] == ["api/handler.go", "runner/run.go"]
    assert _notes(ping) == ["argument to example.com/app/runner.Ping"]
    assert _notes(trace) == ["argument to example.com/app/runner.Trace"]
    assert ping.assumptions == [] and ping.severity == Severity.critical


@needs_opengrep
def test_receiver_type_picks_the_method_of_that_struct():
    # Logger.Exec only logs; the field's and the constructor's type pick Runner.Exec.
    findings = _scan("struct_method").findings
    assert sorted(f.flow[0].line for f in findings) == [15, 22]
    for f in findings:
        assert _notes(f) == ["argument to example.com/app/runner.Runner.Exec"]
        assert f.assumptions == []


@needs_opengrep
def test_variadic_argument_and_return_values():
    by_sink = {(f.sink.file, f.sink.line): f for f in _scan("variadic_returns").findings}
    assert _notes(by_sink[("runner/run.go", 12)]) == ["argument to example.com/app/runner.Shell"]
    # Build's error result is not the value; Lookup quotes the input only in its error.
    assert _notes(by_sink[("api/handler.go", 16)]) == [
        "argument to example.com/app/runner.Build",
        "returned by example.com/app/runner.Build",
    ]
    assert _notes(by_sink[("api/handler.go", 30)]) == [
        "argument to example.com/app/runner.Echo",
        "returned by example.com/app/runner.Echo",
    ]


@needs_opengrep
def test_each_return_position_is_followed_on_its_own():
    # Swap returns Split's second value first: the name is Swap's position 0.
    by_sink = {(f.sink.file, f.sink.line): f for f in _scan("multi_returns").findings}
    assert _notes(by_sink[("api/handler.go", 25)]) == [
        "argument to example.com/app/store.Swap",
        "argument to example.com/app/store.Split",
        "returned by example.com/app/store.Split",
        "returned by example.com/app/store.Swap",
    ]


# Opengrep taints a whole composite literal when one of its fields is tainted, inside a
# function, and the walk follows a call result whole, so a field read is as tainted as
# the struct it is read from. Reading one field of a returned struct takes the taint of
# every field (sound, not precise).
@needs_opengrep
@pytest.mark.xfail(strict=True, reason="struct fields are not tracked apart")
def test_a_struct_field_keeps_only_its_own_taint():
    assert _got(_scan("struct_fields_safe")) == set()


@needs_opengrep
@pytest.mark.parametrize("case", ["iface_fanout", "name_match"])
def test_interface_and_name_match_edges_are_assumptions_that_lower_severity(case):
    (f,) = _scan(case).findings
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [
        ("name-match-call", "api/handler.go", 11)
    ]
    assert "matched by method name" in f.assumptions[0].detail
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


@needs_opengrep
def test_go_cross_file_scan_is_byte_identical_across_runs():
    rules = load_rules()
    first = to_canonical_json(scan(FIXTURES / "struct_method", rules))
    second = to_canonical_json(scan(FIXTURES / "struct_method", rules, cache=False))
    assert first == second


# ---------------------------------------------------------------------------
# The resolver alone
# ---------------------------------------------------------------------------


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    return tmp_path


def _edges(root: Path) -> dict[tuple[str, int], list[tuple]]:
    out: dict[tuple[str, int], list[tuple]] = {}
    for e in resolve_go.resolve_calls(root, cache=False)[0]:
        out.setdefault((e.file, e.line), []).append((e.callee, e.callee_file, e.how))
    return out


def test_imports_map_through_nested_modules_and_replace_directives(tmp_path):
    root = _repo(
        tmp_path,
        {
            "go.mod": "module example.com/app\n\nreplace example.com/lib => ./third/lib\n",
            "third/lib/go.mod": "module example.com/lib\n",
            "third/lib/x/x.go": "package x\n\nfunc Do() {}\n",
            "tools/go.mod": "module example.com/app/tools\n",
            "tools/t/t.go": "package t\n\nfunc Use() {}\n",
            "main.go": (
                "package main\n\nimport (\n"
                '\t"example.com/app/tools/t"\n\t"example.com/lib/x"\n\t"os"\n)\n\n'
                "func main() {\n\tx.Do()\n\tt.Use()\n\tos.Exit(1)\n}\n"
            ),
        },
    )
    edges = _edges(root)
    assert edges[("main.go", 10)] == [("example.com/lib/x.Do", "third/lib/x/x.go", "type-resolved")]
    assert edges[("main.go", 11)] == [
        ("example.com/app/tools/t.Use", "tools/t/t.go", "type-resolved")
    ]
    assert edges[("main.go", 12)] == [("os.Exit", None, "type-resolved")]


def test_build_tagged_twins_both_get_an_edge(tmp_path):
    root = _repo(
        tmp_path,
        {
            "go.mod": "module m\n",
            "run_unix.go": "//go:build unix\n\npackage m\n\nfunc run() {}\n",
            "run_windows.go": "//go:build windows\n\npackage m\n\nfunc run() {}\n",
            "main.go": "package m\n\nfunc Main() {\n\trun()\n}\n",
        },
    )
    assert _edges(root)[("main.go", 4)] == [
        ("m.run", "run_unix.go", "type-resolved"),
        ("m.run", "run_windows.go", "type-resolved"),
    ]


def test_unknown_receivers_match_one_owner_or_stay_unresolved(tmp_path):
    root = _repo(
        tmp_path,
        {
            "go.mod": "module m\n",
            "a.go": (
                "package m\n\ntype A struct{}\n\nfunc (A) Only(s string) {}\n\n"
                "func (A) Both() {}\n\ntype B struct{}\n\nfunc (B) Both() {}\n"
            ),
            "use.go": (
                "package m\n\nfunc Use(xs []A, ys map[string]B) {\n"
                '\tfor _, x := range xs {\n\t\tx.Only("a")\n\t\tx.Both()\n\t\tx.Missing()\n\t}\n}\n'
            ),
        },
    )
    edges = _edges(root)
    assert edges[("use.go", 5)] == [("m.A.Only", "a.go", "name-match")]
    assert edges[("use.go", 6)] == [(None, None, "unresolved")]
    assert edges[("use.go", 7)] == [(None, None, "type-resolved")]  # no repo method: a library


def test_vendor_and_generated_files_are_left_out(tmp_path):
    root = _repo(
        tmp_path,
        {
            "go.mod": "module m\n",
            "vendor/v/v.go": "package v\n\nfunc V() {}\n",
            "gen.go": "// Code generated by x. DO NOT EDIT.\n\npackage m\n\nfunc G() {}\n",
            "main.go": "package m\n\nfunc Main() {\n\tG()\n}\n",
        },
    )
    edges, tables = resolve_go.resolve_calls(root, cache=False)
    assert sorted(tables) == ["main.go"]
    assert [(e.callee, e.how) for e in edges] == [(None, "unresolved")]


def test_resolver_cache_returns_what_a_fresh_run_does(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path / "cache"))
    root = FIXTURES / "struct_method"
    fresh = resolve_go.resolve_calls(root, cache=False)
    assert resolve_go.resolve_calls(root) == fresh  # written

    def parse(*_):
        raise AssertionError("a cached run parses nothing")

    monkeypatch.setattr(resolve_go, "_file", parse)
    assert resolve_go.resolve_calls(root) == fresh  # read back


def test_imports_are_known_by_their_package_name_not_a_method_name(tmp_path):
    # yaml.v3 binds `yaml` and go-openai `openai`: library calls, not the repo's
    # one Unmarshal or NewClient method matched by name.
    root = _repo(
        tmp_path,
        {
            "go.mod": "module m\n",
            "t.go": (
                "package m\n\ntype T struct{}\n\nfunc (T) Unmarshal(a, b any) error { return nil }\n"
                "\nfunc (T) NewClient(k string) {}\n"
            ),
            "use.go": (
                'package m\n\nimport (\n\t"github.com/sashabaranov/go-openai"\n'
                '\t"gopkg.in/yaml.v3"\n)\n\nfunc Use(b []byte, v any) {\n'
                '\tyaml.Unmarshal(b, v)\n\topenai.NewClient("k")\n}\n'
            ),
        },
    )
    edges = _edges(root)
    assert edges[("use.go", 9)] == [("gopkg.in/yaml.v3.Unmarshal", None, "type-resolved")]
    assert edges[("use.go", 10)] == [
        ("github.com/sashabaranov/go-openai.NewClient", None, "type-resolved")
    ]


def test_deep_nesting_in_a_hostile_file_is_no_crash(tmp_path):
    chain, parens, unary = "x" + ".a()" * 3000, "(" * 3000 + "y" + ")" * 3000, "-" * 3000 + "1"
    root = _repo(
        tmp_path,
        {
            "go.mod": "module m\n",
            "a.go": f"package m\n\nvar z = {unary}\n\nfunc F(x T) {{\n\t{chain}.M()\n\t{parens}.N()\n}}\n",
        },
    )
    edges, tables = resolve_go.resolve_calls(root, cache=False)
    assert len(edges) == 3002 and sorted(tables) == ["a.go"]


def test_a_variable_named_after_a_package_is_declared_after_the_call(tmp_path):
    # In `manifest, err := manifest.Load(name)` the new variable's scope starts after
    # the statement, so the call is still the package's; one declared in an earlier
    # block has ended by then.
    root = _repo(
        tmp_path,
        {
            "go.mod": "module m\n",
            "manifest/manifest.go": (
                "package manifest\n\ntype M struct{}\n\n"
                "func Load(name string) (*M, error) { return nil, nil }\n\n"
                "func (m *M) Read() {}\n"
            ),
            "use.go": (
                'package m\n\nimport "m/manifest"\n\nfunc Use(name string) {\n'
                "\tmanifest, err := manifest.Load(name)\n\t_ = err\n\tmanifest.Read()\n}\n\n"
                'func Again(name string) {\n\tif name == "" {\n\t\tmanifest := 0\n'
                "\t\t_ = manifest\n\t}\n\tmanifest, _ := manifest.Load(name)\n\t_ = manifest\n}\n"
            ),
        },
    )
    edges = _edges(root)
    load = [("m/manifest.Load", "manifest/manifest.go", "type-resolved")]
    assert edges[("use.go", 6)] == load
    assert edges[("use.go", 8)] == [("m/manifest.M.Read", "manifest/manifest.go", "type-resolved")]
    assert edges[("use.go", 16)] == load


def test_multi_value_assignments_and_returns_record_each_position(tmp_path):
    root = _repo(
        tmp_path,
        {
            "go.mod": "module m\n",
            "a.go": (
                "package m\n\nfunc Two(s string) (string, string, error) {\n"
                '\treturn "x", s, nil\n}\n\nfunc Fwd(s string) (string, string, error) {\n'
                "\treturn Two(s)\n}\n\nfunc Use(s string) {\n\ta, b, err := Two(s)\n"
                "\tvar c string\n\tc, _, _ = Fwd(s)\n\td := Two\n\t_, _, _, _ = a, b, c, d\n"
                "\t_ = err\n}\n"
            ),
        },
    )
    data = (root / "a.go").read_bytes()
    _, tables = resolve_go.resolve_calls(root, cache=False)
    table = tables["a.go"]

    def text(start, end):
        return data[start:end].decode()

    # Error positions are left out of the returns; a forwarded call has no position.
    returns = {text(s, e): q for s, e, q in table["returns"]}
    assert returns == {'"x"': "m.Two", "s": "m.Two", "Two(s)": "m.Fwd"}
    assert sorted((text(s, e), i) for s, e, i in table["results"]) == [('"x"', 0), ("s", 1)]
    assigns = sorted((text(s, e), text(cs, ce), i) for s, e, cs, ce, i in table["assigns"])
    # The blank identifier holds nothing.
    assert assigns == [
        ("a", "Two(s)", 0),
        ("b", "Two(s)", 1),
        ("c", "Fwd(s)", 0),
        ("err", "Two(s)", 2),
    ]


@needs_opengrep
def test_a_name_matched_call_does_not_hide_a_library_sink(tmp_path):
    # db's type is not known (a range over a slice), so db.Exec is matched by name to
    # Store.Exec, the one repo method of that name. That guess must not make `Exec` a
    # repo call everywhere: here it is database/sql's, and its query is a sink.
    root = _repo(
        tmp_path,
        {
            "go.mod": "module example.com/app\n\ngo 1.21\n",
            "main.go": (
                'package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\n'
                "var dbs []*sql.DB\n\n"
                "func handler(w http.ResponseWriter, r *http.Request) {\n"
                '\tq := r.URL.Query().Get("q")\n\tfor _, db := range dbs {\n'
                '\t\tdb.Exec("SELECT * FROM t WHERE x = \'" + q + "\'")\n\t}\n}\n'
            ),
            "store/store.go": (
                "package store\n\ntype Store struct{}\n\n"
                "func (s *Store) Exec(q string) error { return nil }\n\n"
                'func Use() { s := &Store{}; s.Exec("x") }\n'
            ),
        },
    )
    assert ("main.go", 13, "http_input") in _got(scan(root, load_rules()))


def _plugins(tmp_path: Path, n: int, use: str) -> Path:
    """api.Run calls Executor.Execute, which n repo types have: the first runs its
    argument as a command, the second returns the request's query, the rest are inert."""
    impls = (
        "type E0 struct{}\n\n"
        'func (E0) Execute(cmd string) string { exec.Command("sh", "-c", cmd).Run(); return "" }\n\n'
        "type E1 struct{}\n\n"
        'func (E1) Execute(cmd string) string { return Req.URL.Query().Get("q") }\n\n'
    )
    impls += "".join(
        f"type E{i} struct{{}}\n\nfunc (E{i}) Execute(cmd string) string {{ return cmd }}\n\n"
        for i in range(2, n)
    )
    return _repo(
        tmp_path,
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "api/handler.go": (
                'package api\n\nimport (\n\t"net/http"\n\t"os/exec"\n\n'
                '\t"example.com/app/executor"\n)\n\nvar _ = exec.Command\n\n'
                "func Run(w http.ResponseWriter, r *http.Request) {\n"
                "\tvar ex executor.Executor\n" + use + "}\n"
            ),
            "executor/executor.go": (
                'package executor\n\nimport (\n\t"net/http"\n\t"os/exec"\n)\n\n'
                "var Req *http.Request\n\n"
                "type Executor interface {\n\tExecute(cmd string) string\n}\n\n" + impls
            ),
        },
    )


@needs_opengrep
@pytest.mark.parametrize("n", [3, 12])
def test_a_sink_in_one_of_many_implementations_is_reached_from_the_call(tmp_path, n):
    # Back from the sink in E0 to the interface call is one edge, however many types
    # implement the interface.
    root = _plugins(tmp_path, n, '\tex.Execute(r.FormValue("cmd"))\n')
    assert _got(scan(root, load_rules())) == {("executor/executor.go", 16, "http_input")}


@needs_opengrep
def test_a_wide_call_result_is_not_walked_into_every_implementation(tmp_path):
    # The result reaching a sink would ask what every implementation returns: past the
    # cap that counts once in bounds_hit instead.
    use = '\texec.Command("sh", "-c", ex.Execute("x")).Run()\n'
    few = scan(_plugins(tmp_path / "few", 3, use), load_rules())
    assert _got(few) == {("api/handler.go", 14, "http_input")}
    many = scan(_plugins(tmp_path / "many", 12, use), load_rules())
    assert _got(many) == set()
    assert many.coverage["go"].bounds_hit == 1


# A request struct built from user input in some fields and from config in others: the
# sink reads only the config field, through two struct literals (the ragflow shape).
FIELDS_STORE = """package store

import "net/http"

type Model struct{ URL string }

type Request struct {
	Question string
	Model    Model
}

func Load() Model { return Model{URL: "https://fixed.example/"} }

func Run(req *Request) {
	inner := &Request{Question: req.Question, Model: req.Model}
	fetch(inner)
}

func fetch(req *Request) {
	http.Get(req.Model.URL)
}
"""


def _fields_repo(tmp_path: Path, handler: str, store: str = FIELDS_STORE) -> Path:
    return _repo(
        tmp_path,
        {
            "go.mod": "module example.com/app\n\ngo 1.21\n",
            "api/handler.go": (
                'package api\n\nimport (\n\t"encoding/json"\n\t"net/http"\n\n'
                '\t"example.com/app/store"\n)\n\nvar _ = json.Marshal\n\n' + handler
            ),
            "store/store.go": store,
        },
    )


def _sources(result: ScanResult) -> set[tuple[str, int]]:
    return {(f.flow[0].file, f.flow[0].line) for f in result.findings}


@needs_opengrep
def test_a_struct_literal_field_keeps_only_its_own_value_through_calls(tmp_path):
    root = _fields_repo(
        tmp_path,
        "func Search(w http.ResponseWriter, r *http.Request) {\n"  # line 12
        "\tm := store.Load()\n"
        '\treq := &store.Request{Question: r.FormValue("q"), Model: m}\n'
        "\tstore.Run(req)\n"
        '\tstore.Run(&store.Request{Question: "x", Model: store.Model{URL: r.FormValue("u")}})\n'
        '\tstore.Run(&store.Request{Question: r.FormValue("q")})\n'  # Model left zero
        "}\n",
    )
    assert _sources(scan(root, load_rules())) == {("api/handler.go", 16)}


@needs_opengrep
def test_a_field_the_callee_fills_from_another_field_stays_tainted(tmp_path):
    store = FIELDS_STORE.replace(
        "func fetch(req *Request) {\n",
        "func fetch(req *Request) {\n\treq.Model = Model{URL: req.Question}\n",
    )
    root = _fields_repo(
        tmp_path,
        "func Search(w http.ResponseWriter, r *http.Request) {\n"
        '\treq := &store.Request{Question: r.FormValue("q"), Model: store.Load()}\n'
        "\tstore.Run(req)\n"
        "}\n",
        store,
    )
    assert _sources(scan(root, load_rules())) == {("api/handler.go", 13)}


SHARED_STORE = """package store

import "net/http"

type Sub struct{ URL string }

type Req struct {
	Raw  string
	Sub  *Sub
	List []string
	URL  string
}

func (r Req) Fill() { r.Sub.URL = r.Raw }

func (r *Req) FillAlias() {
	s := r.Sub
	s.URL = r.Raw
}

func fill(s *Sub, v string) { s.URL = v }

func Value(r Req) {
	r.Fill()
	http.Get(r.Sub.URL)
}

func Pointer(r *Req) {
	r.FillAlias()
	http.Get(r.Sub.URL)
}

func Alias(r Req) {
	s := r.Sub
	s.URL = r.Raw
	http.Get(r.Sub.URL)
}

func Passed(r Req) {
	fill(r.Sub, r.Raw)
	http.Get(r.Sub.URL)
}

func Ranged(r Req) {
	for _, r.URL = range r.List {
	}
	http.Get(r.URL)
}
"""


@needs_opengrep
@pytest.mark.parametrize(
    "call",
    [
        # a value receiver copies the pointer field, and writes through it
        'store.Value(store.Req{Raw: r.FormValue("u"), Sub: &store.Sub{}})',
        # a pointer receiver writes through a copy of the field
        'store.Pointer(&store.Req{Raw: r.FormValue("u"), Sub: &store.Sub{}})',
        # the field is copied, or handed on, and written through
        'store.Alias(store.Req{Raw: r.FormValue("u"), Sub: &store.Sub{}})',
        'store.Passed(store.Req{Raw: r.FormValue("u"), Sub: &store.Sub{}})',
        # the field is assigned by a range clause
        'store.Ranged(store.Req{List: []string{r.FormValue("u")}})',
    ],
)
def test_a_field_changed_through_a_shared_value_stays_tainted(tmp_path, call):
    root = _fields_repo(
        tmp_path,
        f"func Search(w http.ResponseWriter, r *http.Request) {{\n\t{call}\n}}\n",
        SHARED_STORE,
    )
    assert _sources(scan(root, load_rules())) == {("api/handler.go", 13)}


@needs_opengrep
def test_a_struct_the_json_binding_fills_stays_tainted_in_every_field(tmp_path):
    root = _fields_repo(
        tmp_path,
        "func Search(w http.ResponseWriter, r *http.Request) {\n"
        "\tvar req store.Request\n"
        "\tif err := json.NewDecoder(r.Body).Decode(&req); err != nil {\n\t\treturn\n\t}\n"
        "\tstore.Run(&req)\n"
        "}\n",
    )
    assert _sources(scan(root, load_rules())) == {("api/handler.go", 14)}


@needs_opengrep
def test_a_name_matched_call_keeps_a_repo_lookup_from_passing_its_argument(tmp_path):
    # x.GetModel on an unknown x is a guess at Store.GetModel. No sink is called
    # GetModel, so the guess leaves the name a repo call: the type-resolved lookup
    # in handler returns a fixed record, not the id it was handed.
    root = _repo(
        tmp_path,
        {
            "go.mod": "module example.com/app\n\ngo 1.21\n",
            "main.go": (
                'package main\n\nimport (\n\t"net/http"\n\n\t"example.com/app/store"\n)\n\n'
                "var others []interface{ GetModel(string) store.Model }\n\n"
                "func handler(w http.ResponseWriter, r *http.Request) {\n"
                '\tid := r.URL.Query().Get("id")\n\ts := &store.Store{}\n'
                "\tm := s.GetModel(id)\n\thttp.Get(m.URL)\n"
                '\tfor _, x := range others {\n\t\tx.GetModel("a")\n\t}\n}\n'
            ),
            "store/store.go": (
                "package store\n\ntype Model struct{ URL string }\n\ntype Store struct{}\n\n"
                'func (s *Store) GetModel(id string) Model { return Model{URL: "https://x.io/"} }\n'
            ),
        },
    )
    edges = _edges(root)
    assert [how for *_, how in edges[("main.go", 17)]] == ["name-match"]
    assert not _got(scan(root, load_rules()))


BAD_REPLACES = (
    "module example.com/m\n\n"
    "replace x.io/long => ./" + "a" * 300 + "\n"
    "replace x.io/nul => ./a\x00b\n"
    "replace x.io/ok => ./ok\n"
)


def test_a_replace_target_that_is_no_path_is_skipped_and_noted(tmp_path):
    root = _repo(
        tmp_path,
        {
            "go.mod": BAD_REPLACES,
            "main.go": 'package main\n\nimport "x.io/ok"\n\nfunc main() { ok.F() }\n',
            "ok/ok.go": "package ok\n\nfunc F() {}\n",
        },
    )
    edges = _edges(root)
    assert edges[("main.go", 5)] == [("example.com/m/ok.F", "ok/ok.go", "type-resolved")]
    assert resolve_go.skipped_modules(root) == ["go.mod"]
    mcp_server._inputs(root.resolve())  # no crash


@pytest.mark.skipif(not hasattr(os, "symlink") or sys.platform == "win32", reason="symlinks")
def test_a_replace_target_in_a_symlink_loop_is_no_directory(tmp_path):
    root = _repo(
        tmp_path,
        {
            "go.mod": "module example.com/m\n\nreplace x.io/loop => ./loop\n",
            "main.go": "package main\n\nfunc main() {}\n",
        },
    )
    (root / "loop").symlink_to("loop")
    assert resolve_go._modules(root, {"."}).replaces == {".": {}}
    mcp_server._inputs(root.resolve())  # no crash


@needs_opengrep
def test_a_scan_notes_a_go_mod_it_could_not_read_whole(tmp_path):
    root = _repo(
        tmp_path,
        {
            "go.mod": BAD_REPLACES,
            "main.go": (
                'package main\n\nimport (\n\t"net/http"\n\t"os/exec"\n)\n\n'
                "func h(w http.ResponseWriter, r *http.Request) {\n"
                '\texec.Command("sh", "-c", r.URL.Query().Get("q")).Run()\n}\n'
            ),
        },
    )
    result = scan(root, load_rules())
    assert ("main.go", 9, "http_input") in _got(result)
    assert result.coverage["go"].failed_files == ["go.mod"]


def test_import_paths_map_by_their_longest_known_prefix():
    mods = resolve_go._Modules(prefixes={"a.io/x": "x", "a.io/x/y": "lib/y", "a.io": "top"})
    assert mods.directory("a.io/x/y/z", ".") == "lib/y/z"
    assert mods.directory("a.io/x/yy", ".") == "x/yy"
    assert mods.directory("a.io/x", ".") == "x"
    assert mods.directory("a.io", ".") == "top"
    assert mods.directory("b.io/x", ".") is None


def test_replace_directives_past_the_cap_are_skipped_and_noted(tmp_path):
    lines = [f"replace x.io/p{i} => ./a\n" for i in range(resolve_go.MAX_REPLACES + 1)]
    root = _repo(
        tmp_path,
        {
            "go.mod": "module example.com/m\n\n" + "".join(lines),
            "main.go": "package main\n\nfunc main() {}\n",
            "a/a.go": "package a\n",
        },
    )
    mods = resolve_go._modules(root, {"."})
    assert len(mods.replaces["."]) == resolve_go.MAX_REPLACES
    assert mods.skipped == ["go.mod"]


def test_a_name_shadowed_in_an_inner_block_keeps_its_type_outside_it(tmp_path):
    # Inside the if, s is a string; after it, s is the receiver again. A call there is
    # the receiver's method, not a guess by method name.
    root = _repo(
        tmp_path,
        {
            "go.mod": "module m\n",
            "a.go": (
                "package m\n\ntype Server struct{}\n\nfunc (s *Server) Run(x string) {}\n\n"
                "type Other struct{}\n\nfunc (o *Other) Run(x string) {}\n\n"
                "func (s *Server) Handle(v any) {\n"
                "\tif s, ok := v.(string); ok {\n\t\t_ = s\n\t}\n"
                '\ts.Run("x")\n}\n'
            ),
        },
    )
    assert _edges(root)[("a.go", 15)] == [("m.Server.Run", "a.go", "type-resolved")]


def test_a_package_named_call_is_no_call_initialized_variable(tmp_path):
    # Package-level variables record a type as (package path, name) and a call as
    # ("call", ...): a package whose path is "call" must not read as the second.
    root = _repo(
        tmp_path,
        {
            "a.go": "package call\n\ntype T struct{}\n\nfunc (T) M() {}\n\nvar x T\n\nfunc f() { x.M() }\n"
        },
    )
    assert _edges(root)[("a.go", 9)] == [("call.T.M", "a.go", "type-resolved")]


NESTED_REPLACE = {
    "go.mod": "module example.com/app\n",
    "main.go": (
        'package main\n\nimport "example.com/app/runner"\n\nfunc main() {\n\trunner.Exec("x")\n}\n'
    ),
    "runner/exec.go": "package runner\n\nfunc Exec(s string) {}\n",
    "tools/go.mod": "module example.com/tools\n\nreplace example.com/app => ./stub\n",
    "tools/stub/s.go": "package stub\n\nfunc S() {}\n",
    "tools/use/u.go": ('package use\n\nimport app "example.com/app"\n\nfunc U() {\n\tapp.S()\n}\n'),
}


def test_a_replace_applies_only_to_files_its_go_mod_governs(tmp_path):
    # Go honours a replace only in the module being built: the nested tools/go.mod
    # remaps example.com/app for its own files, not for the root module's.
    edges = _edges(_repo(tmp_path, NESTED_REPLACE))
    assert edges[("main.go", 6)] == [
        ("example.com/app/runner.Exec", "runner/exec.go", "type-resolved")
    ]
    assert edges[("tools/use/u.go", 6)] == [
        ("example.com/tools/stub.S", "tools/stub/s.go", "type-resolved")
    ]


def test_a_type_named_through_a_replaced_import_has_its_methods(tmp_path):
    # ./local declares its own module path: r.S is local.com/r's S, whose methods,
    # fields and results resolve like any repo type's.
    root = _repo(
        tmp_path,
        {
            "go.mod": "module example.com/app\n\nreplace ext.com/r => ./local\n",
            "local/go.mod": "module local.com/r\n",
            "local/r.go": (
                "package r\n\ntype S struct{ Next *S }\n\nfunc (S) Run(cmd string) {}\n\n"
                "func New() S { return S{} }\n"
            ),
            "main.go": (
                'package main\n\nimport "ext.com/r"\n\nfunc main() {\n'
                '\tvar s r.S\n\ts.Run("a")\n\ts.Next.Run("b")\n\tr.New().Run("c")\n}\n'
            ),
        },
    )
    edges = _edges(root)
    run = ("local.com/r.S.Run", "local/r.go", "type-resolved")
    assert edges[("main.go", 7)] == [run]
    assert edges[("main.go", 8)] == [run]
    assert edges[("main.go", 9)] == [("local.com/r.New", "local/r.go", "type-resolved"), run]


@pytest.mark.skipif(not hasattr(os, "symlink") or sys.platform == "win32", reason="symlinks")
def test_the_cache_follows_a_replace_target_that_changed(tmp_path, monkeypatch):
    # Retargeting a symlink a replace names changes no .go file, go.mod or go.sum,
    # but changes what the import means: the cached edges must not be replayed.
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path / "cache"))
    root = _repo(
        tmp_path / "repo",
        {
            "go.mod": "module example.com/app\n\nreplace example.com/dep => ./link\n",
            "safe/s.go": "package dep\n\nfunc Run(s string) {}\n",
            "vuln/v.go": "package dep\n\nfunc Run(s string) {}\n",
            "main.go": 'package main\n\nimport "example.com/dep"\n\nfunc main() { dep.Run("x") }\n',
        },
    )
    (root / "link").symlink_to("safe")
    first = resolve_go.resolve_calls(root)
    assert [e.callee_file for e in first[0] if e.file == "main.go"] == ["safe/s.go"]
    (root / "link").unlink()
    (root / "link").symlink_to("vuln")
    assert resolve_go.resolve_calls(root) == resolve_go.resolve_calls(root, cache=False)
    assert [e.callee_file for e in resolve_go.resolve_calls(root)[0] if e.file == "main.go"] == [
        "vuln/v.go"
    ]
