"""Tests for the v2 guard check (rowan2.guards).

Most findings are built by hand from tests/v2/fixtures/guards/cases.py so the
dominance and shape logic is tested without Opengrep. One test runs Opengrep on
the py_agent_cases fixed and vulnerable twins."""

import ast
import re
import shutil
import sys
from pathlib import Path

import pytest

from rowan2 import opengrep, resolve_go, resolve_ts
from rowan2.guards import Repo, filter_guarded, guarded
from rowan2.resolve_py import LangserverError, find_langserver
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import EvidenceTier, Finding, FlowStep, Severity, SourceKind, StepKind

FIXTURES = Path(__file__).parent / "fixtures" / "guards"
CASES = "cases.py"
CORPUS = Path(__file__).parents[2] / "benchmark/ground_truth/py_agent_cases/python"


def _finding(
    file: str, source_line: int, var: str, sink_line: int, sink: str, cwe: str = "CWE-918"
) -> Finding:
    return Finding(
        rule={
            "CWE-22": "py-path-traversal",
            "CWE-78": "py-command-injection",
            "CWE-89": "py-sql-injection",
            "CWE-601": "py-open-redirect",
        }.get(cwe, "py-ssrf")
        + ".tool_param",
        cwe=cwe,
        base_severity=Severity.high,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=SourceKind.tool_param,
        flow=[
            FlowStep(file=file, line=source_line, snippet=var, kind=StepKind.source),
            FlowStep(file=file, line=sink_line, snippet=sink, kind=StepKind.sink),
        ],
        message="test",
    )


def _cases(name: str = CASES) -> dict[str, Finding]:
    """One finding per guarded_*/kept_* function: the first parameter is the
    source and the `# sink: <expr>` line is the sink. Names with `_path_` are
    path traversal (CWE-22) findings, `_cmd_` command injection (CWE-78),
    `_sql_` SQL injection (CWE-89), `_redirect_` open redirect (CWE-601), the
    rest SSRF. Cases outside cases.py are keyed `file:function`."""
    text = (FIXTURES / name).read_text(encoding="utf-8")
    lines = text.splitlines()
    cases = {}
    for func in ast.parse(text).body:
        if not isinstance(func, ast.FunctionDef) or not func.name.startswith(("guarded_", "kept_")):
            continue
        sinks = [
            (n, m.group(1))
            for n in range(func.lineno, func.end_lineno + 1)
            if (m := re.search(r"# sink: (.+)$", lines[n - 1]))
        ]
        assert len(sinks) == 1, func.name
        line, expr = sinks[0]
        cwe = "CWE-22" if "_path_" in func.name else "CWE-918"
        if "_cmd_" in func.name:
            cwe = "CWE-78"
        if "_sql_" in func.name:
            cwe = "CWE-89"
        if "_redirect_" in func.name:
            cwe = "CWE-601"
        key = func.name if name == CASES else f"{name}:{func.name}"
        cases[key] = _finding(name, func.lineno, func.args.args[0].arg, line, expr, cwe)
    return cases


CASE_FINDINGS = {
    **_cases(),
    **_cases("redirect_cases.py"),
    **_cases("redirect_cases_flask.py"),
    **_cases("helper_cases.py"),
}


def test_sink_outside_a_function_is_kept(tmp_path):
    """A TypeScript sink at module level has no function to find a guard in."""
    (tmp_path / "app.ts").write_text("x = 1\n", encoding="utf-8")
    finding = _finding("app.ts", 1, "x", 1, "fetch(x)")
    assert filter_guarded(tmp_path, [finding]) == ([finding], [])


@pytest.mark.parametrize("name", sorted(CASE_FINDINGS))
def test_case(name):
    kept, suppressed = filter_guarded(FIXTURES, [CASE_FINDINGS[name]])
    if name.split(":")[-1].startswith("guarded_"):
        assert suppressed == [CASE_FINDINGS[name]] and kept == []
    else:
        assert kept == [CASE_FINDINGS[name]] and suppressed == []


def _lookup_cases() -> dict[str, Finding]:
    """lookup_cases.py findings, with every name the function assigns on the
    flow between the source and the sink."""
    cases = _cases("lookup_cases.py")
    tree = ast.parse((FIXTURES / "lookup_cases.py").read_text(encoding="utf-8"))
    for func in tree.body:
        key = f"lookup_cases.py:{getattr(func, 'name', '')}"
        if key not in cases:
            continue
        finding = cases[key]
        steps = [
            FlowStep(
                file=finding.flow[0].file, line=n.lineno, snippet=n.id, kind=StepKind.propagate
            )
            for n in ast.walk(func)
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
        ]
        cases[key] = finding.model_copy(
            update={"flow": [finding.flow[0], *steps, finding.flow[-1]]}
        )
    return cases


LOOKUP_FINDINGS = _lookup_cases()


@pytest.mark.parametrize("name", sorted(LOOKUP_FINDINGS))
def test_lookup_in_a_fixed_map(name):
    """A value looked up in a constant map of constants is one the code chose."""
    finding = LOOKUP_FINDINGS[name]
    kept, suppressed = filter_guarded(FIXTURES, [finding])
    if name.split(":")[-1].startswith("guarded_"):
        assert suppressed == [finding] and kept == []
    else:
        assert kept == [finding] and suppressed == []


def test_a_helper_returning_a_checked_join_guards_its_result():
    # resolve_under_base returns realpath(join(BASE, p)) only after checking it, so
    # its callers get a checked value (guarded, asked by rowan2.crossfile).
    lines = (FIXTURES / "helper_cases.py").read_text(encoding="utf-8").splitlines()
    start = lines.index("def resolve_under_base(p):") + 1
    ret = lines.index("    return full", start) + 1
    flow = _finding("helper_cases.py", start, "p", ret, "full", "CWE-22").flow
    assert guarded(Repo(FIXTURES), flow, "CWE-22")


@pytest.mark.parametrize(
    ("helper", "ok"),
    [
        ("checked_relative", False),
        ("checked_relative_named", True),
        ("checked_relative_by_helper", True),
    ],
)
def test_a_helper_returning_a_relative_value_after_a_containment_check(helper, ok):
    # realpath(p) inside BASE_DIR says nothing about join(BASE_DIR, p) at a caller
    # (p = "../../etc/passwd", working directory deep inside BASE_DIR); a shape
    # check on p holds wherever p is used.
    lines = (FIXTURES / "helper_cases.py").read_text(encoding="utf-8").splitlines()
    start = lines.index(f"def {helper}(p):") + 1
    ret = lines.index("    return p", start) + 1
    flow = _finding("helper_cases.py", start, "p", ret, "p", "CWE-22").flow
    assert guarded(Repo(FIXTURES), flow, "CWE-22") is ok


def test_generic_predicate_is_a_candidate_not_a_guard():
    finding = CASE_FINDINGS["kept_generic_predicate"]
    candidates: list = []
    kept, _ = filter_guarded(FIXTURES, [finding], candidates)
    assert kept == [finding]
    assert candidates == [(finding, finding.sink.line - 2)]


def test_order_is_preserved_and_deterministic():
    findings = list(CASE_FINDINGS.values())
    first = filter_guarded(FIXTURES, findings)
    assert first == filter_guarded(FIXTURES, findings)
    kept, suppressed = first
    assert kept == [f for f in findings if f in kept]
    assert suppressed == [f for f in findings if f in suppressed]
    assert len(kept) + len(suppressed) == len(findings)


def test_unreadable_or_unparsable_file_is_kept(tmp_path):
    (tmp_path / "broken.py").write_text("def f(x):\n    if x not in A:\n", encoding="utf-8")
    findings = [
        _finding("broken.py", 1, "x", 2, "x"),
        _finding("missing.py", 1, "x", 2, "x"),
    ]
    assert filter_guarded(tmp_path, findings) == (findings, [])


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_corpus_fixed_twins(tmp_path):
    """The in-function guard in fastmcp_sympy_fixed suppresses its finding. The
    read and workbook fixes check the path inside a helper function, which the
    in-file scan does not follow; the cross-file layer does (next test)."""
    names = ["fastmcp_read", "fastmcp_sympy", "fastmcp_workbook"]
    for name in names:
        for variant in ("fixed", "vulnerable"):
            shutil.copy(CORPUS / f"{name}_{variant}.py", tmp_path)
    result = opengrep.scan(tmp_path, load_rules())
    kept, suppressed = filter_guarded(tmp_path, result.findings)
    kept_files = sorted(f.sink.file for f in kept)
    assert [f.sink.file for f in suppressed] == ["fastmcp_sympy_fixed.py"]
    assert kept_files == [
        "fastmcp_read_fixed.py",
        "fastmcp_read_vulnerable.py",
        "fastmcp_sympy_vulnerable.py",
        "fastmcp_workbook_fixed.py",
        "fastmcp_workbook_vulnerable.py",
    ]


def test_predicate_helper_imported_from_another_file(tmp_path):
    """The helper is found through `from pkg.paths import is_inside`, with the
    package under src/."""
    (tmp_path / "src/pkg").mkdir(parents=True)
    (tmp_path / "src/pkg/paths.py").write_text(
        "def is_inside(child, parent):\n    return parent.resolve() in child.resolve().parents\n",
        encoding="utf-8",
    )
    (tmp_path / "src/pkg/app.py").write_text(
        "from pathlib import Path\n"
        "from pkg.paths import is_inside\n\n"
        "BASE = Path('/srv/data')\n\n\n"
        "def read(name):\n"
        "    target = BASE / name\n"
        "    if not is_inside(target, BASE):\n"
        "        raise PermissionError(name)\n"
        "    return target.read_text()\n",
        encoding="utf-8",
    )
    finding = _finding("src/pkg/app.py", 7, "name", 11, "target", "CWE-22")
    finding = finding.model_copy(
        update={
            "flow": [
                finding.flow[0],
                FlowStep(file="src/pkg/app.py", line=8, snippet="target", kind=StepKind.propagate),
                finding.flow[1],
            ]
        }
    )
    assert filter_guarded(tmp_path, [finding]) == ([], [finding])


def test_helper_behind_a_star_import_is_unresolved(tmp_path):
    """A star import may bind any name, so the helper has no one definition."""
    (tmp_path / "lib.py").write_text(
        "import re\n\n\ndef valid(name):\n    return re.fullmatch(r'[a-z]+', name)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import os\n\nfrom lib import *\n\n\n"
        "def run(name):\n"
        "    if not valid(name):\n"
        "        return None\n"
        '    os.system("ls " + name)\n',
        encoding="utf-8",
    )
    finding = _finding("app.py", 6, "name", 9, '"ls " + name', "CWE-78")
    assert filter_guarded(tmp_path, [finding]) == ([finding], [])


def _have_langserver() -> bool:
    try:
        find_langserver()
    except LangserverError:
        return False
    return True


@pytest.mark.skipif(
    opengrep.find_opengrep() is None or not _have_langserver(),
    reason="needs Opengrep and a basedpyright-langserver",
)
def test_scan_follows_helper_guards(tmp_path):
    """A helper that raises unless the path it returns stays in its base protects
    its caller; the vulnerable twins' helpers check nothing."""
    for name in ("fastmcp_read", "fastmcp_workbook"):
        for variant in ("fixed", "vulnerable"):
            shutil.copy(CORPUS / f"{name}_{variant}.py", tmp_path)
    result = scan(tmp_path, load_rules())
    assert sorted(f.sink.file for f in result.findings) == [
        "fastmcp_read_vulnerable.py",
        "fastmcp_workbook_vulnerable.py",
    ]


@pytest.mark.skipif(
    opengrep.find_opengrep() is None or not _have_langserver(),
    reason="needs Opengrep and a basedpyright-langserver",
)
def test_scan_helper_cases(tmp_path):
    """Each kept_* route in scan_helpers.py gives a finding and no guarded_* one does."""
    shutil.copy(FIXTURES / "scan_helpers.py", tmp_path / "app.py")
    tree = ast.parse((tmp_path / "app.py").read_text(encoding="utf-8"))
    routes = [
        f
        for f in tree.body
        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
        and f.name.startswith(("guarded_", "kept_"))
    ]

    def route(line: int) -> str:
        return next((f.name for f in routes if f.lineno <= line <= f.end_lineno), f"line {line}")

    found = sorted({route(f.flow[0].line) for f in scan(tmp_path, load_rules()).findings})
    assert found == sorted(f.name for f in routes if f.name.startswith("kept_"))


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_applies_the_guard_check(tmp_path):
    app = tmp_path / "app.py"
    app.write_text(
        "import os\nimport re\n\nfrom flask import abort, request\n\n\n"
        "def run():\n"
        '    name = request.args["name"]\n'
        '    if not re.fullmatch(r"[a-z]+", name):\n'
        "        abort(400)\n"
        '    os.system("ls " + name)\n',
        encoding="utf-8",
    )
    assert opengrep.scan(app, load_rules()).findings
    assert scan(app, load_rules()).findings == []


# TypeScript, JavaScript and Go: the same shapes, from cases.ts and cases.go.

_CASE_START = re.compile(r"\b((?:guarded|kept)_\w+)\b[^(\n]*\((\w+)")
_LANG_RULE = {".ts": "ts", ".go": "go"}
_CWE_CLASS = {"CWE-22": "path-traversal", "CWE-78": "command-injection", "CWE-89": "sql-injection"}


def _foreign_cases(name: str) -> dict[str, Finding]:
    """One finding per guarded_*/kept_* function, as in _cases(): the first
    parameter is the source and the `// sink: <expr>` line is the sink. Names
    with `_path_` are CWE-22, `_cmd_` CWE-78, `_sql_` CWE-89, the rest SSRF."""
    lines = (FIXTURES / name).read_text(encoding="utf-8").splitlines()
    starts = [(n, m) for n, line in enumerate(lines, 1) if (m := _CASE_START.search(line))]
    cases = {}
    for i, (start, match) in enumerate(starts):
        end = starts[i + 1][0] if i + 1 < len(starts) else len(lines) + 1
        sinks = [
            (n, m.group(1))
            for n in range(start, end)
            if (m := re.search(r"// sink: (.+)$", lines[n - 1]))
        ]
        case = match.group(1)
        assert len(sinks) == 1, case
        cwe = "CWE-918"
        for part, code in (("_path_", "CWE-22"), ("_cmd_", "CWE-78"), ("_sql_", "CWE-89")):
            if part in case:
                cwe = code
        finding = _finding(name, start, match.group(2), sinks[0][0], sinks[0][1], cwe)
        rule = f"{_LANG_RULE[Path(name).suffix]}-{_CWE_CLASS.get(cwe, 'ssrf')}.tool_param"
        cases[f"{name}:{case}"] = finding.model_copy(update={"rule": rule})
    return cases


FOREIGN_FINDINGS = {**_foreign_cases("cases.ts"), **_foreign_cases("cases.go")}


@pytest.mark.parametrize("name", sorted(FOREIGN_FINDINGS))
def test_foreign_case(name):
    finding = FOREIGN_FINDINGS[name]
    kept, suppressed = filter_guarded(FIXTURES, [finding])
    if name.split(":")[1].startswith("guarded_"):
        assert suppressed == [finding] and kept == []
    else:
        assert kept == [finding] and suppressed == []


def test_foreign_cases_in_one_call_keep_order():
    """All cases at once: one extractor run for the TypeScript files, the same
    split as one at a time, input order kept."""
    findings = list(FOREIGN_FINDINGS.values())
    kept, suppressed = filter_guarded(FIXTURES, findings)
    assert suppressed == [f for f in findings if ":guarded_" in _case_key(f)]
    assert kept == [f for f in findings if ":kept_" in _case_key(f)]


def _case_key(finding: Finding) -> str:
    return next(k for k, f in FOREIGN_FINDINGS.items() if f is finding)


# Validation in a repo helper, found through the resolvers' call edges.

HELPER_FINDINGS = {**_foreign_cases("helpers.ts"), **_foreign_cases("helpers.go")}


@pytest.fixture(scope="module")
def fixture_edges():
    try:
        ts_edges = resolve_ts.resolve_calls(FIXTURES, cache=False)[0]
    except resolve_ts.ResolverError:
        pytest.skip("no TypeScript resolver")
    return [*ts_edges, *resolve_go.resolve_calls(FIXTURES, cache=False)[0]]


@pytest.mark.parametrize("name", sorted(HELPER_FINDINGS))
def test_foreign_helper_case(name, fixture_edges):
    finding = HELPER_FINDINGS[name]
    kept, suppressed = filter_guarded(FIXTURES, [finding], edges=fixture_edges)
    if name.split(":")[1].startswith("guarded_"):
        assert suppressed == [finding] and kept == []
    else:
        assert kept == [finding] and suppressed == []


def test_go_helper_column_counts_code_points(tmp_path):
    """The call's column is counted in code points from the start of its line,
    as resolve_go counts an edge's, in a file whose first token is not at byte
    0 and with a non-ASCII name before the call."""
    (tmp_path / "files.go").write_text(
        "\n\npackage files\n\n"
        'import (\n\t"os"\n\t"regexp"\n)\n\n'
        "var nameRE = regexp.MustCompile(`^[a-z]+$`)\n\n"
        "func check(name string) bool {\n"
        "\treturn nameRE.MatchString(name)\n"
        "}\n\n"
        "func read(name string) {\n"
        "\u00f6k := check(name)\n"
        "\tif !\u00f6k {\n"
        "\t\treturn\n"
        "\t}\n"
        "\tos.ReadFile(name)\n"
        "}\n",
        encoding="utf-8",
    )
    finding = _finding("files.go", 16, "name", 21, "name", "CWE-22")
    finding = finding.model_copy(update={"rule": "go-path-traversal.tool_param"})
    edges = resolve_go.resolve_calls(tmp_path, cache=False)[0]
    assert filter_guarded(tmp_path, [finding], edges=edges) == ([], [finding])


def test_foreign_helper_without_edges_is_unresolved():
    """No call edges, no helper: the finding is kept."""
    findings = [
        HELPER_FINDINGS["helpers.ts:guarded_cmd_helper_exit"],
        HELPER_FINDINGS["helpers.go:guarded_cmd_helper_exit"],
    ]
    assert filter_guarded(FIXTURES, findings) == (findings, [])


def test_go_without_tree_sitter_keeps_findings(monkeypatch):
    monkeypatch.setitem(sys.modules, "tree_sitter_go", None)
    finding = FOREIGN_FINDINGS["cases.go:guarded_map_bool"]
    assert filter_guarded(FIXTURES, [finding]) == ([finding], [])


def test_typescript_without_node_keeps_findings(monkeypatch):
    def no_node():
        raise resolve_ts.ResolverError("no node")

    monkeypatch.setattr(resolve_ts, "find_node", no_node)
    finding = FOREIGN_FINDINGS["cases.ts:guarded_includes_const"]
    assert filter_guarded(FIXTURES, [finding]) == ([finding], [])


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_opengrep_go_and_typescript_guards(tmp_path):
    """Real Opengrep findings: the early-exit guard drops the guarded copy of each
    handler and keeps the unguarded one."""
    (tmp_path / "files.go").write_text(
        "package files\n\n"
        'import (\n\t"net/http"\n\t"os"\n\t"path/filepath"\n\t"strings"\n)\n\n'
        'const root = "/srv/notes"\n\n'
        "func readSafe(w http.ResponseWriter, r *http.Request) {\n"
        '\tfull := filepath.Join(root, r.URL.Query().Get("name"))\n'
        '\tif !strings.HasPrefix(full, root+"/") {\n'
        '\t\thttp.Error(w, "bad path", http.StatusBadRequest)\n'
        "\t\treturn\n"
        "\t}\n"
        "\tos.ReadFile(full)\n"
        "}\n\n"
        "func readOpen(w http.ResponseWriter, r *http.Request) {\n"
        '\tfull := filepath.Join(root, r.URL.Query().Get("name"))\n'
        "\tos.ReadFile(full)\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "server.ts").write_text(
        'import express from "express";\n'
        'import { exec } from "child_process";\n\n'
        "const app = express();\n"
        "const NAME_RE = /^[a-z]{1,20}$/;\n\n"
        'app.get("/safe", (req, res) => {\n'
        "  const name = String(req.query.name);\n"
        "  if (!NAME_RE.test(name)) {\n"
        "    return res.status(400).end();\n"
        "  }\n"
        '  exec("ls " + name);\n'
        "});\n\n"
        'app.get("/open", (req, res) => {\n'
        "  const name = String(req.query.name);\n"
        '  exec("ls " + name);\n'
        "});\n",
        encoding="utf-8",
    )
    findings = opengrep.scan(tmp_path, load_rules()).findings
    kept, suppressed = filter_guarded(tmp_path, findings)
    assert sorted((f.sink.file, f.sink.line) for f in suppressed) == [
        ("files.go", 18),
        ("server.ts", 12),
    ]
    assert sorted((f.sink.file, f.sink.line) for f in kept) == [
        ("files.go", 23),
        ("server.ts", 17),
    ]


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_follows_go_and_typescript_helper_guards(tmp_path):
    """A full scan hands the guard check its call edges: the handler behind a
    helper that validates is dropped, the one behind a helper that does not is
    kept."""
    (tmp_path / "files.go").write_text(
        "package files\n\n"
        'import (\n\t"errors"\n\t"net/http"\n\t"os"\n\t"regexp"\n)\n\n'
        "var nameRE = regexp.MustCompile(`^[a-z]{1,20}$`)\n\n"
        "func checkName(name string) error {\n"
        "\tif !nameRE.MatchString(name) {\n"
        '\t\treturn errors.New("bad name")\n'
        "\t}\n"
        "\treturn nil\n"
        "}\n\n"
        "func checkNothing(name string) error {\n"
        "\treturn nil\n"
        "}\n\n"
        "func readSafe(w http.ResponseWriter, r *http.Request) {\n"
        '\tname := r.URL.Query().Get("name")\n'
        "\tif err := checkName(name); err != nil {\n"
        "\t\treturn\n"
        "\t}\n"
        "\tos.ReadFile(name)\n"
        "}\n\n"
        "func readOpen(w http.ResponseWriter, r *http.Request) {\n"
        '\tname := r.URL.Query().Get("name")\n'
        "\tif err := checkNothing(name); err != nil {\n"
        "\t\treturn\n"
        "\t}\n"
        "\tos.ReadFile(name)\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "server.ts").write_text(
        'import express from "express";\n'
        'import { exec } from "child_process";\n\n'
        "const app = express();\n"
        "const NAME_RE = /^[a-z]{1,20}$/;\n\n"
        "function isName(value: string): boolean {\n"
        "  return NAME_RE.test(value);\n"
        "}\n\n"
        "function isAnything(value: string): boolean {\n"
        "  return value.length > 0;\n"
        "}\n\n"
        'app.get("/safe", (req, res) => {\n'
        "  const name = String(req.query.name);\n"
        "  if (!isName(name)) return res.status(400).end();\n"
        '  exec("ls " + name);\n'
        "});\n\n"
        'app.get("/open", (req, res) => {\n'
        "  const name = String(req.query.name);\n"
        "  if (!isAnything(name)) return res.status(400).end();\n"
        '  exec("ls " + name);\n'
        "});\n",
        encoding="utf-8",
    )
    raw = opengrep.scan(tmp_path, load_rules()).findings
    assert {("files.go", 28), ("files.go", 36), ("server.ts", 18), ("server.ts", 24)} <= {
        (f.sink.file, f.sink.line) for f in raw
    }
    found = scan(tmp_path, load_rules(), cache=False).findings
    assert sorted({(f.sink.file, f.sink.line) for f in found}) == [
        ("files.go", 36),
        ("server.ts", 24),
    ]


def test_go_allowlist_written_in_another_package_file(tmp_path):
    """A package-level map is shared by every file of the package: a write in a
    sibling file means it is no constant."""
    guard = (
        "package hosts\n\n"
        'var allowed = map[string]bool{"a.example": true}\n\n'
        "func get(host string) {\n"
        "\tif !allowed[host] {\n"
        "\t\treturn\n"
        "\t}\n"
        "\thttp.Get(host)\n"
        "}\n"
    )
    (tmp_path / "get.go").write_text(guard, encoding="utf-8")
    finding = _finding("get.go", 5, "host", 9, "host")
    assert filter_guarded(tmp_path, [finding]) == ([], [finding])
    (tmp_path / "init.go").write_text(
        'package hosts\n\nfunc init() {\n\tallowed[os.Getenv("EXTRA")] = true\n}\n',
        encoding="utf-8",
    )
    assert filter_guarded(tmp_path, [finding]) == ([finding], [])
    (tmp_path / "init.go").write_text("package hosts\n\nfunc init() {\n", encoding="utf-8")
    assert filter_guarded(tmp_path, [finding]) == ([finding], [])


def test_separator_guard_copied_or_decoded_through_origins(tmp_path):
    """A separator-checked variable copied into another variable (`y = x`) or built
    into a filename (`f"{x}.txt"`) must not suppress when decoded at the sink, nor
    count as guarded() on a return when only copied."""
    (tmp_path / "app.py").write_text(
        "from urllib.parse import unquote\n\n"
        "def read_decoded(raw):\n"
        '    if "/" in raw or ".." in raw:\n'
        "        raise ValueError(raw)\n"
        '    name = f"{raw}.txt"\n'
        "    return open(unquote(name))\n\n"
        "def helper(raw):\n"
        '    if "/" in raw or ".." in raw:\n'
        "        raise ValueError(raw)\n"
        "    out = raw\n"
        "    return out\n",
        encoding="utf-8",
    )
    f_decoded = _finding("app.py", 3, "raw", 7, "open(unquote(name))", cwe="CWE-22")
    assert filter_guarded(tmp_path, [f_decoded]) == ([f_decoded], [])
    f_return = _finding("app.py", 9, "raw", 13, "out", cwe="CWE-22")
    assert not guarded(Repo(tmp_path), f_return.flow, "CWE-22")


def test_walrus_in_guard_test_or_same_line_store_is_not_suppressed(tmp_path):
    (tmp_path / "app.py").write_text(
        'ALLOWED = ("https://ok.example/a",)\n\n'
        "def f1(u, other):\n"
        "    if (u := other) not in ALLOWED:\n"
        "        return None\n"
        "    return requests.get(u)\n\n"
        "def f2(u, other):\n"
        "    if u in ALLOWED: u = other; return requests.get(u)\n",
        encoding="utf-8",
    )
    f1 = _finding("app.py", 3, "u", 6, "requests.get(u)")
    f2 = _finding("app.py", 8, "u", 9, "requests.get(u)")
    assert filter_guarded(tmp_path, [f1, f2]) == ([f1, f2], [])


def test_explain_near_misses_diagnoses_failed_guards(tmp_path):
    from rowan2.guards import explain_near_misses

    (tmp_path / "app.py").write_text(
        "import os, re\n"
        "from urllib.parse import unquote\n"
        'BLOCKED = ("http://169.254.169.254",)\n'
        'MUTABLE = ["https://ok.example/a"]\n'
        "MUTABLE.append('x')\n\n"
        "def uncollapsed(p):\n"
        '    if not p.startswith("/srv/data/"):\n'
        "        return None\n"
        "    return open(p)\n\n"
        "def missing_sep(p):\n"
        "    real = os.path.realpath(p)\n"
        '    if not real.startswith("/srv/data"):\n'
        "        return None\n"
        "    return open(real)\n\n"
        "def blocklist(u):\n"
        "    if u in BLOCKED:\n"
        "        return None\n"
        "    return requests.get(u)\n\n"
        "def mutable_allow(u):\n"
        "    if u not in MUTABLE:\n"
        "        return None\n"
        "    return requests.get(u)\n\n"
        "def unanchored(u):\n"
        '    if not re.match(r"https://ok\\.example/.*", u):\n'
        "        return None\n"
        "    return requests.get(u)\n\n"
        "def partial_sep(p):\n"
        '    if "/" in p or ".." in p:\n'
        "        return None\n"
        "    return open(p)\n\n"
        "def reassigned(u, other):\n"
        '    if u not in ("https://ok.example/a",):\n'
        "        return None\n"
        "    u = other\n"
        "    return requests.get(u)\n\n"
        "def decoded_sink(p):\n"
        '    if "/" in p or "\\\\" in p or ".." in p:\n'
        "        return None\n"
        "    return open(unquote(p))\n\n"
        "def unverified_pred(u):\n"
        "    if not unknown_check(u):\n"
        "        return None\n"
        "    return requests.get(u)\n",
        encoding="utf-8",
    )
    cases = [
        (_finding("app.py", 7, "p", 10, "open(p)", cwe="CWE-22"), 8, "uncollapsed-path"),
        (
            _finding("app.py", 13, "real", 16, "open(real)", cwe="CWE-22"),
            14,
            "prefix-missing-separator",
        ),
        (_finding("app.py", 18, "u", 21, "requests.get(u)"), 19, "blocklist-membership"),
        (_finding("app.py", 23, "u", 26, "requests.get(u)"), 24, "mutable-allowlist"),
        (_finding("app.py", 28, "u", 31, "requests.get(u)"), 29, "unanchored-regex"),
        (_finding("app.py", 33, "p", 36, "open(p)", cwe="CWE-22"), 34, "partial-separator-check"),
        (_finding("app.py", 38, "u", 42, "requests.get(u)"), 39, "reassigned-after-guard"),
        (_finding("app.py", 44, "p", 47, "open(unquote(p))", cwe="CWE-22"), 45, "decoded-at-sink"),
        (_finding("app.py", 49, "u", 52, "requests.get(u)"), 50, "unverified-predicate"),
    ]
    for finding, expected_line, expected_kind in cases:
        misses = explain_near_misses(tmp_path, finding)
        assert len(misses) == 1, (expected_kind, misses)
        assert misses[0]["line"] == expected_line
        assert misses[0]["kind"] == expected_kind
        assert expected_kind.split("-")[0] in misses[0]["reason"] or "'" in misses[0]["reason"]


def test_guard_only_line_map_moves_continuation_lines_too():
    from rowan2.guards import guard_only_line_map

    old = "import os\n\ndef run(host):\n    os.system(\n        host\n    )\n"
    new = old.replace("def run(host):\n", "def run(host):\n    if not host:\n        return\n")
    line_map = guard_only_line_map(old, new)
    assert line_map is not None
    assert line_map[4] == 6  # the call
    assert line_map[5] == 7  # its argument, on a continuation line
    assert line_map[6] == 8  # the closing parenthesis starts no node


def test_explain_near_misses_scheme_only_url_checks_and_non_exiting_branches(tmp_path):
    from rowan2.guards import explain_near_misses

    (tmp_path / "app.py").write_text(
        "from urllib.parse import urlparse\n\n"
        "def scheme_parsed(u):\n"
        "    parsed = urlparse(u)\n"
        '    if parsed.scheme not in ("http", "https"):\n'
        "        return None\n"
        "    return requests.get(u)\n\n"
        "def scheme_inline(u):\n"
        '    if urlparse(u).scheme != "https":\n'
        "        return None\n"
        "    return requests.get(u)\n\n"
        "def logs_only(u):\n"
        '    if u not in ("https://ok.example/a",):\n'
        '        log.warning("unexpected url")\n'
        "    return requests.get(u)\n\n"
        "def falls_back(u):\n"
        '    if u not in ("https://ok.example/a",):\n'
        '        u = "https://ok.example/a"\n'
        "    return requests.get(u)\n\n"
        "def leaves_nested(u, strict):\n"
        '    if u not in ("https://ok.example/a",):\n'
        "        if strict:\n"
        "            raise ValueError(u)\n"
        "    return requests.get(u)\n",
        encoding="utf-8",
    )
    cases = [
        (_finding("app.py", 3, "u", 7, "requests.get(u)"), 5, "url-scheme-only"),
        (_finding("app.py", 9, "u", 12, "requests.get(u)"), 10, "url-scheme-only"),
        (_finding("app.py", 14, "u", 17, "requests.get(u)"), 15, "non-exiting-branch"),
    ]
    for finding, expected_line, expected_kind in cases:
        misses = explain_near_misses(tmp_path, finding)
        assert [(m["line"], m["kind"]) for m in misses] == [(expected_line, expected_kind)]
    # A fallback replaces the value, and a nested raise may leave: neither is explained.
    for finding in (
        _finding("app.py", 19, "u", 22, "requests.get(u)"),
        _finding("app.py", 24, "u", 28, "requests.get(u)"),
    ):
        assert not [
            m for m in explain_near_misses(tmp_path, finding) if m["kind"] == "non-exiting-branch"
        ]


def test_a_finding_carries_its_near_miss_guard_as_a_flow_step(tmp_path):
    (tmp_path / "app.py").write_text(
        'BLOCKED = ("http://169.254.169.254",)\n\n'
        "def fetch(u):\n"
        "    if u in BLOCKED:\n"
        "        return None\n"
        "    return requests.get(u)\n",
        encoding="utf-8",
    )
    from rowan2.guards import with_near_misses

    finding = _finding("app.py", 3, "u", 6, "requests.get(u)")
    (kept,) = with_near_misses(tmp_path, [finding])
    assert [s.line for s in kept.flow] == [3, 4, 6]
    step = kept.flow[1]
    assert step.kind == StepKind.propagate
    assert step.snippet == "if u in BLOCKED:"
    assert step.note.startswith("near-miss guard (blocklist-membership): ")
    assert kept.id == finding.id
    # Given again (the MCP fast path re-checks kept findings), it gets no second one.
    (again,) = with_near_misses(tmp_path, [kept])
    assert again.flow == kept.flow
    # The guard edited in place: its old note goes, the new reason replaces it.
    src = (tmp_path / "app.py").read_text(encoding="utf-8")
    (tmp_path / "app.py").write_text(
        src.replace("if u in BLOCKED:", 'if urlparse(u).scheme != "https":'), encoding="utf-8"
    )
    (edited,) = with_near_misses(tmp_path, [kept])
    assert [s.line for s in edited.flow] == [3, 4, 6]
    assert edited.flow[1].note.startswith("near-miss guard (url-scheme-only): ")
    # And removed: no step is left behind.
    (tmp_path / "app.py").write_text(
        src.replace("    if u in BLOCKED:\n        return None\n", "    pass\n    pass\n"),
        encoding="utf-8",
    )
    (removed,) = with_near_misses(tmp_path, [kept])
    assert [s.line for s in removed.flow] == [3, 6]


# The same near misses for TypeScript and Go, on the kept_* cases of cases.ts and cases.go.
FOREIGN_NEAR_MISSES = {
    "cases.ts:kept_path_prefix_without_separator": "prefix-missing-separator",
    "cases.ts:kept_url_prefix_without_slash": "prefix-missing-separator",
    "cases.ts:kept_path_prefix_decoded_sink": "decoded-at-sink",
    "cases.ts:kept_cmd_regex_unanchored": "unanchored-regex",
    "cases.ts:kept_cmd_regex_end_only": "unanchored-regex",
    "cases.ts:kept_url_scheme_only": "url-scheme-only",
    "cases.ts:kept_url_scheme_only_parsed": "url-scheme-only",
    "cases.ts:kept_reassigned_after_guard": "reassigned-after-guard",
    "cases.ts:kept_reassigned_in_closure": "reassigned-after-guard",
    "cases.ts:kept_branch_only_logs": "non-exiting-branch",
    "cases.go:kept_path_prefix_without_separator": "prefix-missing-separator",
    "cases.go:kept_url_prefix_without_slash": "prefix-missing-separator",
    "cases.go:kept_cmd_regex_unanchored": "unanchored-regex",
    "cases.go:kept_cmd_regex_multiline": "unanchored-regex",
    "cases.go:kept_url_scheme_only": "url-scheme-only",
    "cases.go:kept_else_reassigns": "reassigned-after-guard",
    "cases.go:kept_reassigned_in_closure": "reassigned-after-guard",
    "cases.go:kept_branch_only_logs": "non-exiting-branch",
    "cases.go:kept_http_error_without_return": "non-exiting-branch",
}


@pytest.mark.parametrize("name", sorted(FOREIGN_NEAR_MISSES))
def test_foreign_near_miss(name):
    from rowan2.guards import explain_near_misses

    misses = explain_near_misses(FIXTURES, FOREIGN_FINDINGS[name])
    assert [m["kind"] for m in misses] == [FOREIGN_NEAR_MISSES[name]]


def test_foreign_guards_that_hold_are_no_near_misses():
    from rowan2.guards import explain_near_misses

    for name, finding in FOREIGN_FINDINGS.items():
        if ":guarded_" in name:
            assert explain_near_misses(FIXTURES, finding) == [], name


def test_a_typescript_finding_carries_its_near_miss_guard_as_a_flow_step():
    from rowan2.guards import with_near_misses

    finding = FOREIGN_FINDINGS["cases.ts:kept_url_scheme_only"]
    (kept,) = with_near_misses(FIXTURES, [finding])
    assert len(kept.flow) == 3
    assert kept.flow[1].snippet == 'if (new URL(url).protocol !== "https:") return null;'
    assert kept.flow[1].note.startswith("near-miss guard (url-scheme-only): ")
