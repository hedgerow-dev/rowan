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


def test_python_relative_to_raiser_and_two_hop_helper(tmp_path):
    (tmp_path / "path_safety.py").write_text(
        "from pathlib import Path\n\n"
        "class UnsafePathError(ValueError):\n"
        "    pass\n\n"
        "def assert_within(root: Path, target: Path) -> None:\n"
        "    resolved_root = root.resolve()\n"
        "    resolved_target: Path = target.resolve()\n"
        "    try:\n"
        "        resolved_target.relative_to(resolved_root)\n"
        "    except ValueError as exc:\n"
        "        raise UnsafePathError(str(target)) from exc\n\n"
        "def resolve_under(root: Path, raw: str) -> Path:\n"
        "    candidate = root / raw\n"
        "    resolved = candidate.resolve()\n"
        "    assert_within(root, resolved)\n"
        "    return resolved\n\n"
        "def assert_uncollapsed(root: Path, target: Path) -> None:\n"
        "    try:\n"
        "        target.relative_to(root.resolve())\n"
        "    except ValueError as exc:\n"
        "        raise UnsafePathError(str(target)) from exc\n\n"
        "def assert_self(target: Path) -> None:\n"
        "    resolved = target.resolve()\n"
        "    try:\n"
        "        resolved.relative_to(resolved)\n"
        "    except ValueError as exc:\n"
        "        raise UnsafePathError(str(target)) from exc\n\n"
        "def assert_swallowed(root: Path, target: Path) -> None:\n"
        "    resolved = target.resolve()\n"
        "    try:\n"
        "        resolved.relative_to(root.resolve())\n"
        "    except ValueError:\n"
        "        pass\n\n"
        "def assert_walk_up(root: Path, target: Path) -> None:\n"
        "    resolved = target.resolve()\n"
        "    try:\n"
        "        resolved.relative_to(root.resolve(), walk_up=True)\n"
        "    except ValueError as exc:\n"
        "        raise UnsafePathError(str(target)) from exc\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "from pathlib import Path\n"
        "from path_safety import assert_self, assert_swallowed, assert_uncollapsed, assert_walk_up, resolve_under\n\n"
        "ROOT = Path('/srv/renders')\n\n"
        "def kept_uncollapsed(raw):\n"
        "    target = ROOT / raw\n"
        "    assert_uncollapsed(ROOT, target)\n"
        "    return open(target)\n\n"
        "def kept_self(raw):\n"
        "    target = (ROOT / raw).resolve()\n"
        "    assert_self(target)\n"
        "    return open(target)\n\n"
        "def kept_swallowed(raw):\n"
        "    target = (ROOT / raw).resolve()\n"
        "    assert_swallowed(ROOT, target)\n"
        "    return open(target)\n\n"
        "def kept_walk_up(raw):\n"
        "    target = (ROOT / raw).resolve()\n"
        "    assert_walk_up(ROOT, target)\n"
        "    return open(target)\n",
        encoding="utf-8",
    )
    repo = Repo(tmp_path)
    safe_flow = _finding("path_safety.py", 14, "raw", 18, "resolved", "CWE-22").flow
    assert guarded(repo, safe_flow, "CWE-22")

    kept_cases = [
        _finding("routes.py", 6, "raw", 9, "target", "CWE-22"),
        _finding("routes.py", 11, "raw", 14, "target", "CWE-22"),
        _finding("routes.py", 16, "raw", 19, "target", "CWE-22"),
        _finding("routes.py", 21, "raw", 24, "target", "CWE-22"),
    ]
    kept, suppressed = filter_guarded(tmp_path, kept_cases)
    assert kept == kept_cases
    assert suppressed == []


def test_python_config_dictcomp_allowlist(tmp_path):
    (tmp_path / "allow.py").write_text(
        'IMPORTED_KEYS = frozenset({"host", "port"})\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import os\n"
        "from allow import IMPORTED_KEYS\n\n"
        'ALLOWED_KEYS = {"theme", "lang"}\n'
        'BLOCKED_KEYS = {"ld_preload"}\n\n'
        "def safe_loop(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED_KEYS}\n"
        "    for key, value in safe_body.items():\n"
        '        env_key = f"APP_{key.upper()}"\n'
        "        os.environ[env_key] = str(value)\n\n"
        "def safe_update(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED_KEYS}\n"
        "    os.environ.update(safe_body)\n\n"
        "def safe_imported(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in IMPORTED_KEYS}\n"
        "    for key in safe_body:\n"
        "        os.environ[key] = '1'\n\n"
        "def kept_blocklist(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k not in BLOCKED_KEYS}\n"
        "    os.environ.update(safe_body)\n\n"
        "def kept_value_as_key(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED_KEYS}\n"
        "    for key, value in safe_body.items():\n"
        "        os.environ[value] = '1'\n\n"
        "def kept_mixed_key(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED_KEYS}\n"
        "    for key, value in safe_body.items():\n"
        '        os.environ[f"{key}_{value}"] = "1"\n\n'
        "def kept_mutated_subscript(body, req_k):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED_KEYS}\n"
        "    safe_body[req_k] = '1'\n"
        "    os.environ.update(safe_body)\n\n"
        "def kept_mutated_update(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED_KEYS}\n"
        "    safe_body.update(body)\n"
        "    os.environ.update(safe_body)\n\n"
        "def kept_nonconst_allowed(body, allowed):\n"
        "    safe_body = {k: v for k, v in body.items() if k in allowed}\n"
        "    os.environ.update(safe_body)\n\n"
        "def kept_cmd_value(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED_KEYS}\n"
        "    for key, value in safe_body.items():\n"
        "        os.system(value)\n",
        encoding="utf-8",
    )

    def cfg(line_src, var_src, line_snk, expr_snk, cwe="CWE-15"):
        f = _finding("app.py", line_src, var_src, line_snk, expr_snk, cwe)
        return f.model_copy(
            update={"rule": "py-config-injection.http_input" if cwe == "CWE-15" else f.rule}
        )

    safe_cases = [
        cfg(7, "body", 11, "env_key"),
        cfg(13, "body", 15, "safe_body"),
        cfg(17, "body", 20, "key"),
    ]
    kept_cases = [
        cfg(22, "body", 24, "safe_body"),
        cfg(26, "body", 29, "value"),
        cfg(31, "body", 34, 'f"{key}_{value}"'),
        cfg(36, "body", 39, "safe_body"),
        cfg(41, "body", 44, "safe_body"),
        cfg(46, "body", 48, "safe_body"),
        cfg(50, "body", 53, "value", cwe="CWE-78"),
    ]
    kept, suppressed = filter_guarded(tmp_path, [*safe_cases, *kept_cases])
    assert suppressed == safe_cases
    assert kept == kept_cases


def test_python_config_dictcomp_bypasses_and_relative_import(tmp_path):
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "consts.py").write_text(
        'REL_KEYS = frozenset({"host", "port"})\nMUT_KEYS = ["theme", "lang"]\n',
        encoding="utf-8",
    )
    (tmp_path / "mutator.py").write_text(
        'from consts import MUT_KEYS as MK\nMK.append("LD_PRELOAD")\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import os\n"
        "from . import consts\n"
        "from .consts import REL_KEYS\n"
        "from consts import MUT_KEYS\n"
        'ALLOWED = {"theme", "lang"}\n\n'
        "def safe_annotated(body):\n"
        "    safe_body: dict[str, str] = {k: v for k, v in body.items() if k in REL_KEYS}\n"
        "    os.environ.update(safe_body)\n\n"
        "def kept_subscript_value(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        '    os.environ[safe_body["theme"]] = "1"\n\n'
        "def kept_get_value(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        '    os.environ[safe_body.get("theme")] = "1"\n\n'
        "def kept_multi_gen(body):\n"
        '    safe_body = {k: v for k in ["theme"] if k in ALLOWED for k, v in body.items()}\n'
        "    os.environ.update(safe_body)\n\n"
        "def kept_walrus(body):\n"
        '    k = "theme"\n'
        "    safe_body = {k: v for x, v in body.items() if k in ALLOWED and (k := x)}\n"
        "    os.environ.update(safe_body)\n\n"
        "def kept_preloop_key(body, key):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        '    env_key = f"APP_{key.upper()}"\n'
        "    for key, value in safe_body.items():\n"
        "        os.environ[env_key] = str(value)\n\n"
        "def kept_aliased_mut(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in MUT_KEYS}\n"
        "    os.environ.update(safe_body)\n",
        encoding="utf-8",
    )

    def cfg(line_src, var_src, line_snk, expr_snk):
        f = _finding("app.py", line_src, var_src, line_snk, expr_snk, "CWE-15")
        return f.model_copy(update={"rule": "py-config-injection.http_input"})

    safe = [cfg(7, "body", 9, "safe_body")]
    kept = [
        cfg(11, "body", 13, 'safe_body["theme"]'),
        cfg(15, "body", 17, 'safe_body.get("theme")'),
        cfg(19, "body", 21, "safe_body"),
        cfg(23, "body", 26, "safe_body"),
        cfg(28, "key", 32, "env_key"),
        cfg(34, "body", 36, "safe_body"),
    ]
    got_kept, got_suppressed = filter_guarded(tmp_path, [*safe, *kept])
    assert got_suppressed == safe
    assert got_kept == kept


def test_ts_tainted_base_and_http_options(tmp_path):
    (tmp_path / "server.js").write_text(
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        'const http = require("http");\n\n'
        "function keptRelTaintedBase(dir, target) {\n"
        "  const resolved = path.resolve(dir, target);\n"
        "  const rel = path.relative(dir, resolved);\n"
        '  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;\n'
        "  return fs.readFileSync(resolved);\n"
        "}\n\n"
        "function keptPrefixTaintedBase(dir, target) {\n"
        "  const root = path.resolve(dir);\n"
        "  const pref = root + path.sep;\n"
        "  const resolved = path.resolve(root, target);\n"
        "  if (!resolved.startsWith(pref)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n\n"
        "function safeInlineHttp(p) {\n"
        '  return http.request({ hostname: "127.0.0.1", port: 3001, path: "/" + p });\n'
        "}\n\n"
        "function safeVarHttp(p) {\n"
        '  const opts = { hostname: "127.0.0.1", port: 3001, path: "/" + p };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptTaintedHostname(h) {\n"
        '  const opts = { hostname: h, port: 3001, path: "/" };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptTaintedHost(h) {\n"
        '  const opts = { host: h, port: 3001, path: "/" };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptTaintedPort(port) {\n"
        '  const opts = { hostname: "127.0.0.1", port, path: "/" };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptTaintedSocket(sock) {\n"
        '  const opts = { hostname: "127.0.0.1", socketPath: sock, path: "/" };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptSpreadOpts(userOpts) {\n"
        '  const opts = { ...userOpts, hostname: "127.0.0.1" };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptMutatedOpts(h) {\n"
        '  const opts = { hostname: "127.0.0.1", port: 3001, path: "/" };\n'
        "  opts.hostname = h;\n"
        "  return http.request(opts);\n"
        "}\n",
        encoding="utf-8",
    )

    def ts_finding(src_line, src_var, sink_line, sink_expr, rule, cwe, mid=()):
        flow = [
            FlowStep(file="server.js", line=src_line, snippet=src_var, kind=StepKind.source),
            *(
                FlowStep(file="server.js", line=ln, snippet=sn, kind=StepKind.propagate)
                for ln, sn in mid
            ),
            FlowStep(file="server.js", line=sink_line, snippet=sink_expr, kind=StepKind.sink),
        ]
        return Finding(
            rule=rule,
            cwe=cwe,
            base_severity=Severity.high,
            evidence_tier=EvidenceTier.taint_flow,
            source_kind=SourceKind.http_input,
            flow=flow,
            message="test",
        )

    safe_cases = [
        ts_finding(
            20,
            "p",
            21,
            '{ hostname: "127.0.0.1", port: 3001, path: "/" + p }',
            "ts-ssrf.http_input",
            "CWE-918",
        ),
        ts_finding(24, "p", 26, "opts", "ts-ssrf.http_input", "CWE-918", mid=[(25, "opts")]),
    ]
    kept_cases = [
        ts_finding(
            5,
            "dir",
            9,
            "resolved",
            "ts-path-traversal.http_input",
            "CWE-22",
            mid=[(6, "resolved")],
        ),
        ts_finding(
            12,
            "dir",
            17,
            "resolved",
            "ts-path-traversal.http_input",
            "CWE-22",
            mid=[(13, "root"), (15, "resolved")],
        ),
        ts_finding(29, "h", 31, "opts", "ts-ssrf.http_input", "CWE-918", mid=[(30, "opts")]),
        ts_finding(34, "h", 36, "opts", "ts-ssrf.http_input", "CWE-918", mid=[(35, "opts")]),
        ts_finding(39, "port", 41, "opts", "ts-ssrf.http_input", "CWE-918", mid=[(40, "opts")]),
        ts_finding(44, "sock", 46, "opts", "ts-ssrf.http_input", "CWE-918", mid=[(45, "opts")]),
        ts_finding(49, "userOpts", 51, "opts", "ts-ssrf.http_input", "CWE-918", mid=[(50, "opts")]),
        ts_finding(54, "h", 57, "opts", "ts-ssrf.http_input", "CWE-918", mid=[(56, "opts")]),
    ]
    kept, suppressed = filter_guarded(tmp_path, [*safe_cases, *kept_cases])
    assert suppressed == safe_cases
    assert kept == kept_cases


def test_ts_thermos_bypass_regressions(tmp_path):
    (tmp_path / "app.js").write_text(
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        'const http = require("http");\n\n'
        "function keptExpressHttpHost(req) {\n"
        '  const opts = { hostname: req.query.host, port: 3001, path: "/" };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptExpressRelDir(req) {\n"
        '  const resolved = path.resolve(req.query.dir, "x");\n'
        "  const rel = path.relative(req.query.dir, resolved);\n"
        '  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;\n'
        "  return fs.readFileSync(resolved);\n"
        "}\n\n"
        "function keptExpressPrefixDir(req) {\n"
        '  const resolved = path.resolve(req.query.dir, "x");\n'
        "  if (!resolved.startsWith(path.resolve(req.query.dir) + path.sep)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n\n"
        "function keptConditionalHost(flag, evilHost) {\n"
        '  let targetHost = "127.0.0.1";\n'
        "  if (flag) { targetHost = evilHost; }\n"
        '  const opts = { hostname: targetHost, port: 3001, path: "/" };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptSameLineFetch(evilUrl) {\n"
        '  fetch(evilUrl); http.request({ hostname: "127.0.0.1", port: 3001, path: "/" });\n'
        "}\n\n"
        "function keptGetterHost(h) {\n"
        '  const opts = { get hostname() { return h; }, path: "/" };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptMethodLookup(ip) {\n"
        '  const opts = { hostname: "127.0.0.1", lookup(h, o, cb) { cb(null, ip, 4); } };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptCreateConn(evilFn) {\n"
        '  const opts = { hostname: "127.0.0.1", createConnection: evilFn, path: "/" };\n'
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptObjectAssignOpts(h) {\n"
        '  const opts = { hostname: "127.0.0.1", port: 3001, path: "/" };\n'
        "  Object.assign(opts, { hostname: h });\n"
        "  return http.request(opts);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "axios_alias.js").write_text(
        'const http = require("axios");\n'
        "function keptAxiosAlias(evilUrl) {\n"
        "  const opts = { url: evilUrl };\n"
        "  return http.request(opts);\n"
        "}\n",
        encoding="utf-8",
    )

    def ts(file, src_line, src_sn, sink_line, sink_sn, rule, cwe, mid=()):
        flow = [
            FlowStep(file=file, line=src_line, snippet=src_sn, kind=StepKind.source),
            *(FlowStep(file=file, line=ln, snippet=sn, kind=StepKind.propagate) for ln, sn in mid),
            FlowStep(file=file, line=sink_line, snippet=sink_sn, kind=StepKind.sink),
        ]
        return Finding(
            rule=rule,
            cwe=cwe,
            base_severity=Severity.high,
            evidence_tier=EvidenceTier.taint_flow,
            source_kind=SourceKind.http_input,
            flow=flow,
            message="test",
        )

    kept_cases = [
        ts(
            "app.js", 6, "req.query.host", 7, "opts", "ts-ssrf.http_input", "CWE-918", [(6, "opts")]
        ),
        ts(
            "app.js",
            11,
            "req.query.dir",
            14,
            "resolved",
            "ts-path-traversal.http_input",
            "CWE-22",
            [(11, "resolved")],
        ),
        ts(
            "app.js",
            18,
            "req.query.dir",
            20,
            "resolved",
            "ts-path-traversal.http_input",
            "CWE-22",
            [(18, "resolved")],
        ),
        ts(
            "app.js",
            23,
            "evilHost",
            27,
            "opts",
            "ts-ssrf.http_input",
            "CWE-918",
            [(25, "targetHost"), (26, "opts")],
        ),
        ts("app.js", 30, "evilUrl", 31, "evilUrl", "ts-ssrf.http_input", "CWE-918"),
        ts("app.js", 34, "h", 36, "opts", "ts-ssrf.http_input", "CWE-918", [(35, "opts")]),
        ts("app.js", 39, "ip", 41, "opts", "ts-ssrf.http_input", "CWE-918", [(40, "opts")]),
        ts("app.js", 44, "evilFn", 46, "opts", "ts-ssrf.http_input", "CWE-918", [(45, "opts")]),
        ts("app.js", 49, "h", 52, "opts", "ts-ssrf.http_input", "CWE-918"),
        ts(
            "axios_alias.js",
            2,
            "evilUrl",
            4,
            "opts",
            "ts-ssrf.http_input",
            "CWE-918",
            [(3, "opts")],
        ),
    ]
    kept, suppressed = filter_guarded(tmp_path, kept_cases)
    assert suppressed == []
    assert kept == kept_cases


def test_second_pass_thermos_regressions(tmp_path):
    (tmp_path / "allow.py").write_text(
        'KEYS = {"theme", "lang"}\nKEYS.add("LD_PRELOAD")\n',
        encoding="utf-8",
    )
    (tmp_path / "py_cases.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "from allow import KEYS\n"
        'ALLOWED = {"theme", "lang"}\n\n'
        "def assert_root_str(target: Path) -> None:\n"
        "    resolved = target.resolve()\n"
        '    resolved.relative_to("/")\n\n'
        "def assert_root_path(target: Path) -> None:\n"
        "    resolved = target.resolve()\n"
        '    resolved.relative_to(Path("/"))\n\n'
        "def kept_rel_root_str(raw):\n"
        "    target = Path(raw).resolve()\n"
        "    assert_root_str(target)\n"
        "    return open(target)\n\n"
        "def kept_rel_root_path(raw):\n"
        "    target = Path(raw).resolve()\n"
        "    assert_root_path(target)\n"
        "    return open(target)\n\n"
        "def kept_request_form_key(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    for key, value in safe_body.items():\n"
        "        os.environ[request.form[key]] = value\n\n"
        "def kept_unscanned_import(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in KEYS}\n"
        "    os.environ.update(safe_body)\n",
        encoding="utf-8",
    )
    py_kept = [
        _finding("py_cases.py", 14, "raw", 17, "target", "CWE-22"),
        _finding("py_cases.py", 19, "raw", 22, "target", "CWE-22"),
        _finding("py_cases.py", 24, "body", 27, "request.form[key]", "CWE-15").model_copy(
            update={"rule": "py-config-injection.http_input"}
        ),
        _finding("py_cases.py", 29, "body", 31, "safe_body", "CWE-15").model_copy(
            update={"rule": "py-config-injection.http_input"}
        ),
    ]
    kept, suppressed = filter_guarded(tmp_path, py_kept, scanned=["py_cases.py"])
    assert suppressed == []
    assert kept == py_kept

    (tmp_path / "opts.js").write_text(
        'const http = require("http");\n\n'
        "function keptAlias(h) {\n"
        '  const opts = { hostname: "127.0.0.1", path: "/" };\n'
        "  const alias = opts;\n"
        "  alias.hostname = h;\n"
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptWrappedArg(h) {\n"
        '  const opts = { hostname: "127.0.0.1", path: "/" };\n'
        "  mutate({ opts }, h);\n"
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptNewEscape(h) {\n"
        '  const opts = { hostname: "127.0.0.1", path: "/" };\n'
        "  new Mutator(opts, h);\n"
        "  return http.request(opts);\n"
        "}\n\n"
        "function keptProtoKey(p) {\n"
        '  const opts = { hostname: "127.0.0.1", "__proto__": p };\n'
        "  return http.request(opts);\n"
        "}\n",
        encoding="utf-8",
    )
    js_kept = [
        Finding(
            rule="ts-ssrf.http_input",
            cwe="CWE-918",
            base_severity=Severity.high,
            evidence_tier=EvidenceTier.taint_flow,
            source_kind=SourceKind.http_input,
            flow=[
                FlowStep(file="opts.js", line=src, snippet=sn, kind=StepKind.source),
                FlowStep(file="opts.js", line=snk, snippet="opts", kind=StepKind.sink),
            ],
            message="test",
        )
        for src, sn, snk in [
            (3, "h", 7),
            (10, "h", 13),
            (16, "h", 19),
            (22, "p", 24),
        ]
    ]
    kept, suppressed = filter_guarded(tmp_path, js_kept)
    assert suppressed == []
    assert kept == js_kept


def test_python_sequential_try_expanduser_and_ifelse_resolve(tmp_path):
    (tmp_path / "path_safety.py").write_text(
        "from pathlib import Path\n\n"
        "class UnsafePathError(ValueError):\n"
        "    pass\n\n"
        "def assert_within(root: Path, path: Path) -> None:\n"
        "    try:\n"
        "        resolved_root = root.expanduser().resolve()\n"
        "        resolved_path = path.expanduser().resolve()\n"
        "    except RuntimeError as exc:\n"
        "        raise UnsafePathError(str(exc)) from exc\n"
        "    try:\n"
        "        resolved_path.relative_to(resolved_root)\n"
        "    except ValueError as exc:\n"
        "        raise UnsafePathError(str(exc)) from exc\n\n"
        "def assert_within_finally_ret(root: Path, path: Path) -> None:\n"
        "    try:\n"
        "        resolved_root = root.expanduser().resolve()\n"
        "        resolved_path = path.expanduser().resolve()\n"
        "    except RuntimeError as exc:\n"
        "        raise UnsafePathError(str(exc)) from exc\n"
        "    try:\n"
        "        resolved_path.relative_to(resolved_root)\n"
        "    except ValueError as exc:\n"
        "        raise UnsafePathError(str(exc)) from exc\n"
        "    finally:\n"
        "        return None\n\n"
        "def assert_within_clobbered(root: Path, path: Path) -> None:\n"
        "    try:\n"
        "        resolved_root = root.expanduser().resolve()\n"
        "        resolved_path = path.expanduser().resolve()\n"
        "    except RuntimeError as exc:\n"
        "        raise UnsafePathError(str(exc)) from exc\n"
        "    resolved_path = root\n"
        "    try:\n"
        "        resolved_path.relative_to(resolved_root)\n"
        "    except ValueError as exc:\n"
        "        raise UnsafePathError(str(exc)) from exc\n\n"
        "def resolve_under(root: Path, raw_path: str, allow_absolute: bool = True) -> Path:\n"
        "    candidate = Path(raw_path).expanduser()\n"
        "    if candidate.is_absolute():\n"
        "        if not allow_absolute:\n"
        "            raise UnsafePathError('abs')\n"
        "        resolved = candidate.resolve()\n"
        "    else:\n"
        "        resolved = (root / candidate).resolve()\n"
        "    assert_within(root, resolved)\n"
        "    return resolved\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "from pathlib import Path\n"
        "from path_safety import assert_within, assert_within_clobbered, assert_within_finally_ret\n\n"
        "ROOT = Path('/srv/renders')\n\n"
        "def kept_unexpanded(raw):\n"
        "    assert_within(ROOT, raw)\n"
        "    return open(raw)\n\n"
        "def kept_partial_if(raw, cond):\n"
        "    resolved = Path(raw)\n"
        "    if cond:\n"
        "        resolved = resolved.resolve()\n"
        "    assert_within(ROOT, resolved)\n"
        "    return open(resolved)\n\n"
        "def kept_finally_return(raw):\n"
        "    resolved = (ROOT / raw).resolve()\n"
        "    assert_within_finally_ret(ROOT, resolved)\n"
        "    return open(resolved)\n\n"
        "def kept_tainted_root(raw, root):\n"
        "    resolved = Path(raw).resolve()\n"
        "    assert_within(root, resolved)\n"
        "    return open(resolved)\n\n"
        "def kept_clobbered(raw):\n"
        "    resolved = (ROOT / raw).resolve()\n"
        "    assert_within_clobbered(ROOT, resolved)\n"
        "    return open(resolved)\n",
        encoding="utf-8",
    )
    repo = Repo(tmp_path)
    safe_flow = _finding("path_safety.py", 42, "raw_path", 51, "resolved", "CWE-22").flow
    assert guarded(repo, safe_flow, "CWE-22")

    kept_cases = [
        _finding("routes.py", 6, "raw", 8, "raw", "CWE-22"),
        _finding("routes.py", 10, "raw", 15, "resolved", "CWE-22"),
        _finding("routes.py", 17, "raw", 20, "resolved", "CWE-22"),
        _finding("routes.py", 22, "root", 25, "resolved", "CWE-22"),
        _finding("routes.py", 27, "raw", 30, "resolved", "CWE-22"),
    ]
    kept, suppressed = filter_guarded(tmp_path, kept_cases)
    assert suppressed == []
    assert kept == kept_cases


def test_python_config_dictcomp_nested_closure_and_helper(tmp_path):
    (tmp_path / "keys.py").write_text(
        'PROJECT_FIELDS = frozenset({"project_dir"})\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import os\n"
        "from keys import PROJECT_FIELDS\n\n"
        'ALLOWED = {"host", "port", "project_dir"}\n\n'
        "def _validate_const_key(d):\n"
        '    if "project_dir" in d and d["project_dir"]:\n'
        '        d["project_dir"] = "normalized"\n\n'
        "def _mutate_dyn_key(d, k):\n"
        '    d[k] = "1"\n\n'
        "def _mutate_update(d, other):\n"
        "    d.update(other)\n\n"
        "def _alias_escape(d):\n"
        "    x = d\n"
        "    return x\n\n"
        "def safe_nested(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    _validate_const_key(safe_body)\n"
        "    def apply_settings():\n"
        "        for key, value in safe_body.items():\n"
        '            env_key = f"APP_{key.upper()}"\n'
        "            os.environ[env_key] = str(value)\n"
        "    if PROJECT_FIELDS.intersection(safe_body):\n"
        "        apply_settings()\n\n"
        "def kept_outer_dyn_mut(body, req_k):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    def apply_settings():\n"
        "        for key, value in safe_body.items():\n"
        '            env_key = f"APP_{key.upper()}"\n'
        "            os.environ[env_key] = str(value)\n"
        '    safe_body[req_k] = "1"\n'
        "    apply_settings()\n\n"
        "def kept_helper_dyn_mut(body, req_k):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    _mutate_dyn_key(safe_body, req_k)\n"
        "    for key, value in safe_body.items():\n"
        '        env_key = f"APP_{key.upper()}"\n'
        "        os.environ[env_key] = str(value)\n\n"
        "def kept_helper_update(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    _mutate_update(safe_body, body)\n"
        "    for key, value in safe_body.items():\n"
        '        env_key = f"APP_{key.upper()}"\n'
        "        os.environ[env_key] = str(value)\n\n"
        "def kept_helper_alias(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    _alias_escape(safe_body)\n"
        "    for key, value in safe_body.items():\n"
        '        env_key = f"APP_{key.upper()}"\n'
        "        os.environ[env_key] = str(value)\n\n"
        "def kept_shadowed_inner(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    def apply_settings():\n"
        "        safe_body = body\n"
        "        for key, value in safe_body.items():\n"
        '            env_key = f"APP_{key.upper()}"\n'
        "            os.environ[env_key] = str(value)\n"
        "    apply_settings()\n\n"
        "def kept_def_before_assign(body):\n"
        "    def apply_settings():\n"
        "        for key, value in safe_body.items():\n"
        '            env_key = f"APP_{key.upper()}"\n'
        "            os.environ[env_key] = str(value)\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    apply_settings()\n\n"
        "def kept_nonconst_intersection(body, obj):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    obj.intersection(safe_body)\n"
        "    for key, value in safe_body.items():\n"
        '        env_key = f"APP_{key.upper()}"\n'
        "        os.environ[env_key] = str(value)\n",
        encoding="utf-8",
    )

    def cfg(line_src, line_snk, expr_snk="env_key"):
        f = _finding("app.py", line_src, "body", line_snk, expr_snk, "CWE-15")
        return f.model_copy(update={"rule": "py-config-injection.http_input"})

    safe = [cfg(21, 26)]
    kept = [
        cfg(31, 35),
        cfg(40, 44),
        cfg(47, 51),
        cfg(54, 58),
        cfg(61, 66),
        cfg(70, 73),
        cfg(79, 82),
    ]
    got_kept, got_suppressed = filter_guarded(tmp_path, [*safe, *kept])
    assert got_suppressed == safe
    assert got_kept == kept


def test_python_thermos_guard_bypasses(tmp_path):
    # 1. CWE-22 bypasses found by thermos security + quality reviewers.
    (tmp_path / "ps.py").write_text(
        "from pathlib import Path\n\n"
        "class UnsafePathError(ValueError):\n"
        "    pass\n\n"
        "def assert_within(root: Path, path: Path) -> None:\n"
        "    try:\n"
        "        resolved_root = root.expanduser().resolve()\n"
        "        resolved_path = path.expanduser().resolve()\n"
        "    except RuntimeError as exc:\n"
        "        raise UnsafePathError(str(exc)) from exc\n"
        "    try:\n"
        "        resolved_path.relative_to(resolved_root)\n"
        "    except ValueError as exc:\n"
        "        raise UnsafePathError(str(exc)) from exc\n\n"
        "def assert_except_return(root: Path, path: Path, ignore: bool = False) -> None:\n"
        "    try:\n"
        "        resolved_root = root.expanduser().resolve()\n"
        "        resolved_path = path.expanduser().resolve()\n"
        "    except RuntimeError as exc:\n"
        "        if ignore:\n"
        "            return None\n"
        "        raise UnsafePathError(str(exc)) from exc\n"
        "    try:\n"
        "        resolved_path.relative_to(resolved_root)\n"
        "    except ValueError as exc:\n"
        "        raise UnsafePathError(str(exc)) from exc\n\n"
        "def outer_tainted_root(path: Path) -> None:\n"
        "    resolved = Path(path).resolve()\n"
        "    root = resolved.parent\n"
        "    assert_within(root, resolved)\n\n"
        "def assert_except_alias(root: Path, path: Path) -> None:\n"
        "    p = path.resolve()\n"
        "    try:\n"
        "        raise ValueError()\n"
        "    except ValueError as p:\n"
        "        pass\n"
        "    p.relative_to(root.resolve())\n\n"
        "def assert_def_shadows(root: Path, path: Path) -> None:\n"
        "    p = path.resolve()\n"
        "    def p():\n"
        "        return root\n"
        "    p.relative_to(root.resolve())\n\n"
        "def assert_exp_clears_abs(root: Path, path: Path) -> None:\n"
        "    rp = path.resolve()\n"
        "    rp = rp.expanduser()\n"
        "    rp.relative_to(root.resolve())\n",
        encoding="utf-8",
    )
    (tmp_path / "r22.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "from ps import assert_def_shadows, assert_except_alias, assert_except_return, assert_exp_clears_abs, assert_within, outer_tainted_root\n\n"
        "ROOT = Path('/srv/renders')\n\n"
        "def k_except_ret(raw):\n"
        "    resolved = (ROOT / raw).resolve()\n"
        "    assert_except_return(ROOT, resolved)\n"
        "    return open(resolved)\n\n"
        "def k_outer_tainted(raw):\n"
        "    outer_tainted_root(raw)\n"
        "    return open(raw)\n\n"
        "def k_derived_root(raw):\n"
        "    resolved = Path(raw).resolve()\n"
        "    root = os.path.dirname(resolved)\n"
        "    assert_within(root, resolved)\n"
        "    return open(resolved)\n\n"
        "def k_walrus_if(raw):\n"
        "    resolved = Path(raw).resolve()\n"
        "    if not (resolved := Path(raw)):\n"
        "        resolved = Path(raw).resolve()\n"
        "    assert_within(ROOT, resolved)\n"
        "    return open(resolved)\n\n"
        "def k_starred(raw, extra):\n"
        "    resolved = (ROOT / raw).resolve()\n"
        "    assert_within(*extra, resolved)\n"
        "    return open(resolved)\n\n"
        "def k_except_alias(raw):\n"
        "    assert_except_alias(ROOT, raw)\n"
        "    return open(raw)\n\n"
        "def k_def_shadows(raw):\n"
        "    assert_def_shadows(ROOT, raw)\n"
        "    return open(raw)\n\n"
        "def k_exp_clears(raw):\n"
        "    assert_exp_clears_abs(ROOT, raw)\n"
        "    return open(raw)\n",
        encoding="utf-8",
    )
    kept_22 = [
        _finding("r22.py", 7, "raw", 10, "resolved", "CWE-22"),
        _finding("r22.py", 12, "raw", 14, "raw", "CWE-22"),
        _finding("r22.py", 16, "raw", 20, "resolved", "CWE-22"),
        _finding("r22.py", 22, "raw", 27, "resolved", "CWE-22"),
        _finding("r22.py", 29, "raw", 32, "resolved", "CWE-22"),
        _finding("r22.py", 34, "raw", 36, "raw", "CWE-22"),
        _finding("r22.py", 38, "raw", 40, "raw", "CWE-22"),
        _finding("r22.py", 42, "raw", 44, "raw", "CWE-22"),
    ]
    got_kept, got_supp = filter_guarded(tmp_path, kept_22)
    assert got_supp == []
    assert got_kept == kept_22

    # 2. CWE-15 bypasses found by thermos security + quality reviewers.
    (tmp_path / "k15.py").write_text(
        'PROJECT_FIELDS = frozenset({"project_dir"})\n', encoding="utf-8"
    )
    (tmp_path / "r15.py").write_text(
        "import os\n"
        "from k15 import PROJECT_FIELDS\n\n"
        'ALLOWED = {"host", "port"}\n\n'
        "def _safe_helper(d):\n"
        "    return len(d)\n\n"
        "def k_unlisted_literal_write(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        '    safe_body["LD_PRELOAD"] = body["evil"]\n'
        "    for key, value in safe_body.items():\n"
        '        env_key = f"APP_{key.upper()}"\n'
        "        os.environ[env_key] = str(value)\n\n"
        "def k_outer_shadows_allowed(body, ALLOWED):\n"
        "    def inner():\n"
        "        safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "        for key, value in safe_body.items():\n"
        '            env_key = f"APP_{key.upper()}"\n'
        "            os.environ[env_key] = str(value)\n"
        "    inner()\n\n"
        "def k_outer_shadows_pf(body, PROJECT_FIELDS):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    PROJECT_FIELDS.intersection(safe_body)\n"
        "    for key, value in safe_body.items():\n"
        '        env_key = f"APP_{key.upper()}"\n'
        "        os.environ[env_key] = str(value)\n\n"
        "def k_nested_shadows_helper(body):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    def inner(_safe_helper):\n"
        "        _safe_helper(safe_body)\n"
        "    inner(lambda d: d.update(body))\n"
        "    for key, value in safe_body.items():\n"
        '        env_key = f"APP_{key.upper()}"\n'
        "        os.environ[env_key] = str(value)\n\n"
        "def k_outer_shadows_len(body, len):\n"
        "    safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    len(safe_body)\n"
        "    for key, value in safe_body.items():\n"
        '        env_key = f"APP_{key.upper()}"\n'
        "        os.environ[env_key] = str(value)\n\n"
        "def k_nonlocal_shadows_helper(evil, body):\n"
        "    _safe_helper = evil\n"
        "    def outer():\n"
        "        nonlocal _safe_helper\n"
        "        safe_body = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "        _safe_helper(safe_body)\n"
        "        for key, value in safe_body.items():\n"
        '            env_key = f"APP_{key.upper()}"\n'
        "            os.environ[env_key] = str(value)\n"
        "    outer()\n",
        encoding="utf-8",
    )

    def cfg15(line_src, line_snk):
        f = _finding("r15.py", line_src, "body", line_snk, "env_key", "CWE-15")
        return f.model_copy(update={"rule": "py-config-injection.http_input"})

    kept_15 = [
        cfg15(9, 13),
        cfg15(16, 19),
        cfg15(22, 26),
        cfg15(28, 34),
        cfg15(36, 40),
        cfg15(45, 49),
    ]
    got_kept_15, got_supp_15 = filter_guarded(tmp_path, kept_15)
    assert got_supp_15 == []
    assert got_kept_15 == kept_15


def test_mass_assignment_allowlist_and_schema_unpack_guards(tmp_path):
    (tmp_path / "schemas.py").write_text(
        "import dataclasses\n"
        "from pydantic import BaseModel, ConfigDict\n"
        "from sqlalchemy import Column, Integer, String\n"
        "class Base:\n"
        "    pass\n"
        "class UpdateSchema(BaseModel):\n"
        "    bio: str\n"
        "class OpenPatch(BaseModel):\n"
        '    model_config = ConfigDict(extra="allow")\n'
        "    bio: str\n"
        "class HybridUser(BaseModel, Base):\n"
        "    bio: str\n"
        "@dataclasses.dataclass(frozen=True)\n"
        "class PatchDC:\n"
        "    bio: str\n"
        "class UserRow:\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    name = Column(String)\n"
        "class AdminUser:\n"
        "    id = Column(Integer, primary_key=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "views.py").write_text(
        "import schemas\n"
        "from schemas import AdminUser, HybridUser, OpenPatch, UpdateSchema, UserRow\n"
        'ALLOWED = {"bio", "display_name"}\n'
        "def safe_loop(body, user):\n"
        "    for k, v in body.items():\n"
        "        if k in ALLOWED:\n"
        "            setattr(user, k, v)\n"
        "def safe_dictcomp(body):\n"
        "    safe = {k: v for k, v in body.items() if k in ALLOWED}\n"
        "    return UserRow(**safe)\n"
        "def safe_pydantic(body):\n"
        "    return UpdateSchema(**body)\n"
        "def safe_dataclass(body):\n"
        "    return schemas.PatchDC(**body)\n"
        "def vuln_loop(body, user):\n"
        "    for k, v in body.items():\n"
        "        setattr(user, k, v)\n"
        "def vuln_orm_unpack(body):\n"
        "    return UserRow(**body)\n"
        "def vuln_extra_allow(body):\n"
        "    return OpenPatch(**body)\n"
        "def vuln_hybrid(body):\n"
        "    return HybridUser(**body)\n"
        "def vuln_cond(body, other, cond):\n"
        "    return AdminUser(**body) if cond else UpdateSchema(**other)\n",
        encoding="utf-8",
    )

    def ma(line_src, src_snip, line_snk, snk_snip):
        return _finding("views.py", line_src, src_snip, line_snk, snk_snip, "CWE-915").model_copy(
            update={"rule": "py-mass-assignment.http_input"}
        )

    findings = [
        ma(4, "body", 7, "k"),
        ma(8, "body", 10, "safe"),
        ma(11, "body", 12, "body"),
        ma(13, "body", 14, "body"),
        ma(15, "body", 17, "k"),
        ma(18, "body", 19, "body"),
        ma(20, "body", 21, "body"),
        ma(22, "body", 23, "body"),
        ma(24, "body", 25, "body"),
    ]
    kept, suppressed = filter_guarded(tmp_path, findings)
    assert [f.sink.line for f in suppressed] == [7, 10, 12, 14]
    assert [f.sink.line for f in kept] == [17, 19, 21, 23, 25]


def test_returning_path_cleaner_guard(tmp_path):
    (tmp_path / "helpers.py").write_text(
        "from pathlib import Path\n"
        "def sanitize_imported(filename, input_dir):\n"
        '    clean = filename.replace("/", "").replace("\\\\", "").replace("..", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        "    if not final.is_relative_to(input_dir.resolve()):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "from urllib.parse import unquote\n"
        "from helpers import sanitize_imported\n"
        'INPUT_DIR = Path("/srv/uploads")\n'
        "def sanitize_local(filename, input_dir):\n"
        '    clean = filename.replace("/", "").replace("\\\\", "").replace("..", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        "    if not final.is_relative_to(input_dir.resolve()):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def sanitize_relto(filename, input_dir):\n"
        '    clean = filename.replace("/", "").replace("\\\\", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        "    final.relative_to(input_dir.resolve())\n"
        "    return clean\n"
        "def bad_no_backslash(filename, input_dir):\n"
        '    clean = filename.replace("/", "").replace("..", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        "    if not final.is_relative_to(input_dir.resolve()):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def bad_counted(filename, input_dir):\n"
        '    clean = filename.replace("/", "", 1).replace("\\\\", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        "    if not final.is_relative_to(input_dir.resolve()):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def bad_dot_repl(filename, input_dir):\n"
        '    clean = filename.replace("/", ".").replace("\\\\", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        "    if not final.is_relative_to(input_dir.resolve()):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def bad_no_containment(filename, input_dir):\n"
        '    clean = filename.replace("/", "").replace("\\\\", "").replace("..", "")\n'
        "    return clean\n"
        "def bad_no_raise(filename, input_dir):\n"
        '    clean = filename.replace("/", "").replace("\\\\", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        "    if not final.is_relative_to(input_dir.resolve()):\n"
        "        print('bad')\n"
        "    return clean\n"
        "def bad_early_return(filename, input_dir, flag):\n"
        "    if flag:\n"
        "        return filename\n"
        '    clean = filename.replace("/", "").replace("\\\\", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        "    if not final.is_relative_to(input_dir.resolve()):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def safe_local(raw):\n"
        "    safe_name = sanitize_local(raw, INPUT_DIR)\n"
        "    target = INPUT_DIR / safe_name\n"
        "    return open(target)\n"
        "def safe_imported(raw):\n"
        "    safe_name = sanitize_imported(raw, INPUT_DIR)\n"
        "    return open(os.path.join(INPUT_DIR, safe_name))\n"
        "def safe_inline(raw):\n"
        "    target = INPUT_DIR / sanitize_local(raw, INPUT_DIR)\n"
        "    return open(target)\n"
        "def safe_relto(raw):\n"
        "    safe_name = sanitize_relto(raw, INPUT_DIR)\n"
        "    return open(INPUT_DIR / safe_name)\n"
        "class Uploader:\n"
        "    def __init__(self, d):\n"
        "        self.input_dir = d\n"
        "    def _clean(self, filename, input_dir):\n"
        '        clean = filename.replace("/", "").replace("\\\\", "")\n'
        "        final = (input_dir / clean).resolve()\n"
        "        if not final.is_relative_to(input_dir.resolve()):\n"
        "            raise ValueError(filename)\n"
        "        return clean\n"
        "    def save(self, raw):\n"
        "        safe_name = self._clean(raw, self.input_dir)\n"
        "        return open(self.input_dir / safe_name)\n"
        "def vuln_no_backslash(raw):\n"
        "    safe_name = bad_no_backslash(raw, INPUT_DIR)\n"
        "    return open(INPUT_DIR / safe_name)\n"
        "def vuln_counted(raw):\n"
        "    safe_name = bad_counted(raw, INPUT_DIR)\n"
        "    return open(INPUT_DIR / safe_name)\n"
        "def vuln_dot_repl(raw):\n"
        "    safe_name = bad_dot_repl(raw, INPUT_DIR)\n"
        "    return open(INPUT_DIR / safe_name)\n"
        "def vuln_no_containment(raw):\n"
        "    safe_name = bad_no_containment(raw, INPUT_DIR)\n"
        "    return open(INPUT_DIR / safe_name)\n"
        "def vuln_no_raise(raw):\n"
        "    safe_name = bad_no_raise(raw, INPUT_DIR)\n"
        "    return open(INPUT_DIR / safe_name)\n"
        "def vuln_early_return(raw, flag):\n"
        "    safe_name = bad_early_return(raw, INPUT_DIR, flag)\n"
        "    return open(INPUT_DIR / safe_name)\n"
        "def vuln_tainted_base(raw, user_dir):\n"
        "    safe_name = sanitize_local(raw, user_dir)\n"
        "    return open(user_dir / safe_name)\n"
        "def vuln_decoded(raw):\n"
        "    safe_name = sanitize_local(raw, INPUT_DIR)\n"
        "    return open(INPUT_DIR / unquote(safe_name))\n"
        "def vuln_reassigned(raw, other):\n"
        "    safe_name = sanitize_local(raw, INPUT_DIR)\n"
        "    safe_name = other\n"
        "    return open(INPUT_DIR / safe_name)\n",
        encoding="utf-8",
    )

    def pf(src_line, src_snip, sink_line, sink_snip, mid=()):
        flow = [
            FlowStep(file="app.py", line=src_line, snippet=src_snip, kind=StepKind.source),
            *(
                FlowStep(file="app.py", line=ln, snippet=sn, kind=StepKind.propagate)
                for ln, sn in mid
            ),
            FlowStep(file="app.py", line=sink_line, snippet=sink_snip, kind=StepKind.sink),
        ]
        return Finding(
            rule="py-path-traversal.http_input",
            cwe="CWE-22",
            source_kind="http_input",
            base_severity="high",
            severity="high",
            evidence_tier=EvidenceTier.taint_flow,
            message="m",
            flow=flow,
        )

    safe_findings = [
        pf(52, "raw", 55, "target", mid=[(53, "safe_name")]),
        pf(56, "raw", 58, "os.path.join(INPUT_DIR, safe_name)", mid=[(57, "safe_name")]),
        pf(59, "raw", 61, "target", mid=[(60, "target")]),
        pf(62, "raw", 64, "INPUT_DIR / safe_name", mid=[(63, "safe_name")]),
        pf(74, "raw", 76, "safe_name", mid=[(75, "safe_name")]),
    ]
    vuln_findings = [
        pf(77, "raw", 79, "INPUT_DIR / safe_name", mid=[(78, "safe_name")]),
        pf(80, "raw", 82, "INPUT_DIR / safe_name", mid=[(81, "safe_name")]),
        pf(83, "raw", 85, "INPUT_DIR / safe_name", mid=[(84, "safe_name")]),
        pf(86, "raw", 88, "INPUT_DIR / safe_name", mid=[(87, "safe_name")]),
        pf(89, "raw", 91, "INPUT_DIR / safe_name", mid=[(90, "safe_name")]),
        pf(92, "raw", 94, "INPUT_DIR / safe_name", mid=[(93, "safe_name")]),
        pf(95, "user_dir", 97, "user_dir / safe_name", mid=[(96, "safe_name")]),
        pf(98, "raw", 100, "INPUT_DIR / unquote(safe_name)", mid=[(99, "safe_name")]),
        pf(101, "raw", 104, "INPUT_DIR / safe_name", mid=[(102, "safe_name")]),
    ]
    kept, suppressed = filter_guarded(tmp_path, [*safe_findings, *vuln_findings])
    assert [f.sink.line for f in suppressed] == [f.sink.line for f in safe_findings]
    assert [f.sink.line for f in kept] == [f.sink.line for f in vuln_findings]


def test_ts_ternary_separator_root_guard(tmp_path):
    (tmp_path / "paths.js").write_text(
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        "function safeVar(rootInput, p) {\n"
        "  const root = path.resolve(rootInput);\n"
        "  const normalizedRoot = root.endsWith(path.sep) ? root : root + path.sep;\n"
        "  const resolved = path.resolve(root, p);\n"
        "  if (!resolved.startsWith(normalizedRoot)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n"
        "function safeNegated(rootInput, p) {\n"
        "  const root = path.resolve(rootInput);\n"
        "  const normalizedRoot = !root.endsWith(path.sep) ? root + path.sep : root;\n"
        "  const resolved = path.resolve(root, p);\n"
        "  if (!resolved.startsWith(normalizedRoot)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n"
        "function safeInline(rootInput, p) {\n"
        "  const root = path.resolve(rootInput);\n"
        "  const resolved = path.resolve(root, p);\n"
        "  if (!resolved.startsWith(root.endsWith(path.sep) ? root : root + path.sep)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n"
        "function safeEqOrPrefix(rootInput, p) {\n"
        "  const root = path.resolve(rootInput);\n"
        "  const normalizedRoot = root.endsWith(path.sep) ? root : root + path.sep;\n"
        "  const resolved = path.resolve(root, p);\n"
        "  if (resolved !== root && !resolved.startsWith(normalizedRoot)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n"
        "function badSwapped(rootInput, p) {\n"
        "  const root = path.resolve(rootInput);\n"
        "  const normalizedRoot = root.endsWith(path.sep) ? root + path.sep : root;\n"
        "  const resolved = path.resolve(root, p);\n"
        "  if (!resolved.startsWith(normalizedRoot)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n"
        "function badBareRoot(p) {\n"
        '  const root = "/";\n'
        "  const normalizedRoot = root.endsWith(path.sep) ? root : root + path.sep;\n"
        "  const resolved = path.resolve(root, p);\n"
        "  if (!resolved.startsWith(normalizedRoot)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n"
        "function badTaintedRoot(req) {\n"
        "  const root = path.resolve(req.query.dir);\n"
        "  const normalizedRoot = root.endsWith(path.sep) ? root : root + path.sep;\n"
        "  const resolved = path.resolve(root, req.query.file);\n"
        "  if (!resolved.startsWith(normalizedRoot)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n"
        "function badNonSep(rootInput, p) {\n"
        "  const root = path.resolve(rootInput);\n"
        '  const normalizedRoot = root.endsWith("x") ? root : root + path.sep;\n'
        "  const resolved = path.resolve(root, p);\n"
        "  if (!resolved.startsWith(normalizedRoot)) return null;\n"
        "  return fs.readFileSync(resolved);\n"
        "}\n",
        encoding="utf-8",
    )

    def tf(src_line, src_snip, sink_line):
        return Finding(
            rule="ts-path-traversal.http_input",
            cwe="CWE-22",
            source_kind="http_input",
            base_severity="high",
            severity="high",
            evidence_tier=EvidenceTier.taint_flow,
            message="m",
            flow=[
                FlowStep(file="paths.js", line=src_line, snippet=src_snip, kind=StepKind.source),
                FlowStep(file="paths.js", line=sink_line, snippet="resolved", kind=StepKind.sink),
            ],
        )

    safe_ts = [
        tf(3, "p", 8),
        tf(10, "p", 15),
        tf(17, "p", 21),
        tf(23, "p", 28),
    ]
    vuln_ts = [
        tf(30, "p", 35),
        tf(37, "p", 42),
        tf(44, "req", 49),
        tf(51, "p", 56),
    ]
    kept, suppressed = filter_guarded(tmp_path, [*safe_ts, *vuln_ts])
    assert [f.sink.line for f in suppressed] == [8, 15, 21, 28]
    assert [f.sink.line for f in kept] == [35, 42, 49, 56]


def test_wave5_thermos_security_regressions(tmp_path):
    (tmp_path / "cleaners.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "INPUT_DIR = Path('/srv/uploads')\n"
        "def clean_ok(filename, input_dir):\n"
        '    clean = filename.replace("/", "").replace("\\\\", "").replace("..", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        "    if not final.is_relative_to(input_dir.resolve()):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def clean_local_root(filename):\n"
        '    base = "/"\n'
        '    clean = filename.replace("/", "").replace("\\\\", "")\n'
        "    final = (Path(base) / clean).resolve()\n"
        "    if not final.is_relative_to(base):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def clean_reassigned_base(filename, get_a, get_b):\n"
        "    base = get_a()\n"
        '    clean = filename.replace("/", "").replace("\\\\", "")\n'
        "    final = (base / clean).resolve()\n"
        "    base = get_b()\n"
        "    if not final.is_relative_to(base):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def clean_reassigned_clean(filename, input_dir):\n"
        '    clean = filename.replace("/", "").replace("\\\\", "").replace("..", "")\n'
        "    final = (input_dir / clean).resolve()\n"
        '    clean = filename.replace("/", "").replace("\\\\", "")\n'
        "    if not final.is_relative_to(input_dir.resolve()):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def clean_multi_assign_taint(filename):\n"
        "    a = b = filename\n"
        '    base = Path("/app") / a\n'
        '    clean = filename.replace("/", "").replace("\\\\", "")\n'
        "    final = (base / clean).resolve()\n"
        "    if not final.is_relative_to(base):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def clean_aug_assign_taint(filename):\n"
        '    base = "/app/"\n'
        "    base += filename\n"
        '    clean = filename.replace("/", "").replace("\\\\", "")\n'
        "    final = (Path(base) / clean).resolve()\n"
        "    if not final.is_relative_to(Path(base)):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def clean_tuple_unpack_taint(filename):\n"
        '    a, b = filename, ""\n'
        '    base = Path("/app") / a\n'
        '    clean = filename.replace("/", "").replace("\\\\", "")\n'
        "    final = (base / clean).resolve()\n"
        "    if not final.is_relative_to(base):\n"
        "        raise ValueError(filename)\n"
        "    return clean\n"
        "def caller_inline_subscript(name, request):\n"
        '    p = os.path.join(INPUT_DIR, request.args["dir"], clean_ok(name, INPUT_DIR))\n'
        "    return open(p)\n"
        "def caller_inline_transitive(name):\n"
        "    sub = name\n"
        "    p = INPUT_DIR / sub / clean_ok(name, INPUT_DIR)\n"
        "    return open(p)\n"
        "def caller_bare_root_arg(name):\n"
        '    safe = clean_ok(name, Path("/"))\n'
        "    return open(INPUT_DIR / safe)\n"
        "def caller_local_root_helper(name):\n"
        "    safe = clean_local_root(name)\n"
        "    return open(INPUT_DIR / safe)\n"
        "def caller_reassigned_base(name, get_a, get_b):\n"
        "    safe = clean_reassigned_base(name, get_a, get_b)\n"
        "    return open(INPUT_DIR / safe)\n"
        "def caller_reassigned_clean(name):\n"
        "    safe = clean_reassigned_clean(name, INPUT_DIR)\n"
        "    return open(INPUT_DIR / safe)\n"
        "def caller_multi_assign(name):\n"
        "    safe = clean_multi_assign_taint(name)\n"
        "    return open(INPUT_DIR / safe)\n"
        "def caller_aug_assign(name):\n"
        "    safe = clean_aug_assign_taint(name)\n"
        "    return open(INPUT_DIR / safe)\n"
        "def caller_tuple_unpack(name):\n"
        "    safe = clean_tuple_unpack_taint(name)\n"
        "    return open(INPUT_DIR / safe)\n"
        "def caller_local_bare_root_arg(name):\n"
        '    root = "/"\n'
        "    safe = clean_ok(name, root)\n"
        "    return open(INPUT_DIR / safe)\n",
        encoding="utf-8",
    )

    def pyf(src_line, sink_line, sink_snip, mid=()):
        return Finding(
            rule="py-path-traversal.http_input",
            cwe="CWE-22",
            source_kind="http_input",
            base_severity="high",
            severity="high",
            evidence_tier=EvidenceTier.taint_flow,
            message="m",
            flow=[
                FlowStep(file="cleaners.py", line=src_line, snippet="name", kind=StepKind.source),
                *(
                    FlowStep(file="cleaners.py", line=ln, snippet=sn, kind=StepKind.propagate)
                    for ln, sn in mid
                ),
                FlowStep(file="cleaners.py", line=sink_line, snippet=sink_snip, kind=StepKind.sink),
            ],
        )

    py_vulns = [
        pyf(56, 58, "p", mid=[(57, "p")]),
        pyf(59, 62, "p", mid=[(61, "p")]),
        pyf(63, 65, "INPUT_DIR / safe", mid=[(64, "safe")]),
        pyf(66, 68, "INPUT_DIR / safe", mid=[(67, "safe")]),
        pyf(69, 71, "INPUT_DIR / safe", mid=[(70, "safe")]),
        pyf(72, 74, "INPUT_DIR / safe", mid=[(73, "safe")]),
        pyf(75, 77, "INPUT_DIR / safe", mid=[(76, "safe")]),
        pyf(78, 80, "INPUT_DIR / safe", mid=[(79, "safe")]),
        pyf(81, 83, "INPUT_DIR / safe", mid=[(82, "safe")]),
        pyf(84, 87, "INPUT_DIR / safe", mid=[(86, "safe")]),
    ]
    kept, suppressed = filter_guarded(tmp_path, py_vulns)
    assert suppressed == []
    assert [f.sink.line for f in kept] == [f.sink.line for f in py_vulns]

    (tmp_path / "ts_bypasses.js").write_text(
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        "function bareRootTernary(p) {\n"
        '  const BASE = "/";\n'
        "  const target = path.resolve(BASE, p);\n"
        '  if (!target.startsWith(BASE.endsWith("/") ? BASE : BASE + "/")) return null;\n'
        "  return fs.readFileSync(target);\n"
        "}\n"
        "function bareRootBranch(flag, p) {\n"
        '  const target = path.resolve("/safe", p);\n'
        '  if (!target.startsWith(flag ? "/safe/" : "/")) return null;\n'
        "  return fs.readFileSync(target);\n"
        "}\n"
        "function mismatchedSep(dir, p) {\n"
        "  const root = path.resolve(dir);\n"
        "  const target = path.resolve(root, p);\n"
        '  if (!target.startsWith(root.endsWith("\\\\") ? root : root + "/")) return null;\n'
        "  return fs.readFileSync(target);\n"
        "}\n"
        "function whitespaceCollision(p) {\n"
        '  const target = path.resolve("a b", p);\n'
        '  const pref = path.resolve("a b").endsWith("/") ? path.resolve("a b") : path.resolve("ab") + "/";\n'
        "  if (!target.startsWith(pref)) return null;\n"
        "  return fs.readFileSync(target);\n"
        "}\n",
        encoding="utf-8",
    )

    def tsf(src_line, sink_line):
        return Finding(
            rule="ts-path-traversal.http_input",
            cwe="CWE-22",
            source_kind="http_input",
            base_severity="high",
            severity="high",
            evidence_tier=EvidenceTier.taint_flow,
            message="m",
            flow=[
                FlowStep(file="ts_bypasses.js", line=src_line, snippet="p", kind=StepKind.source),
                FlowStep(
                    file="ts_bypasses.js", line=sink_line, snippet="target", kind=StepKind.sink
                ),
            ],
        )

    ts_vulns = [tsf(3, 7), tsf(9, 12), tsf(14, 18), tsf(20, 24)]
    ts_kept, ts_supp = filter_guarded(tmp_path, ts_vulns)
    assert ts_supp == []
    assert [f.sink.line for f in ts_kept] == [7, 12, 18, 24]


def test_ts_conditional_path_resolve_result_object(tmp_path):
    (tmp_path / "helpers.js").write_text(
        'const path = require("path");\n'
        "function validateOk(projectRoot, targetPath) {\n"
        "  const resolved = path.isAbsolute(targetPath)\n"
        "    ? path.resolve(targetPath)\n"
        "    : path.resolve(projectRoot, targetPath);\n"
        "  const normalizedRoot = path.resolve(projectRoot) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        '    return { valid: false, error: "outside" };\n'
        "  }\n"
        "  return { valid: true, resolved };\n"
        "}\n"
        "function validateMissingResolve(projectRoot, targetPath) {\n"
        "  const resolved = path.isAbsolute(targetPath)\n"
        "    ? targetPath\n"
        "    : path.resolve(projectRoot, targetPath);\n"
        "  const normalizedRoot = path.resolve(projectRoot) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        '    return { valid: false, error: "outside" };\n'
        "  }\n"
        "  return { valid: true, resolved };\n"
        "}\n"
        "function validateBareRoot(projectRoot, targetPath) {\n"
        "  const resolved = path.isAbsolute(targetPath)\n"
        '    ? path.resolve("/")\n'
        "    : path.resolve(projectRoot, targetPath);\n"
        "  const normalizedRoot = path.resolve(projectRoot) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        '    return { valid: false, error: "outside" };\n'
        "  }\n"
        "  return { valid: true, resolved };\n"
        "}\n"
        "function validateNoGuard(projectRoot, targetPath) {\n"
        "  const resolved = path.isAbsolute(targetPath)\n"
        "    ? path.resolve(targetPath)\n"
        "    : path.resolve(projectRoot, targetPath);\n"
        "  return { valid: true, resolved };\n"
        "}\n"
        "function validateBadErrorReturn(projectRoot, targetPath) {\n"
        "  const resolved = path.isAbsolute(targetPath)\n"
        "    ? path.resolve(targetPath)\n"
        "    : path.resolve(projectRoot, targetPath);\n"
        "  const normalizedRoot = path.resolve(projectRoot) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        "    return { valid: false, resolved: targetPath };\n"
        "  }\n"
        "  return { valid: true, resolved };\n"
        "}\n",
        encoding="utf-8",
    )

    def make_flow(src_line, src_snip, mid_line, ret_line, ret_snip):
        return [
            FlowStep(file="helpers.js", line=src_line, snippet=src_snip, kind=StepKind.source),
            FlowStep(file="helpers.js", line=mid_line, snippet="resolved", kind=StepKind.propagate),
            FlowStep(file="helpers.js", line=ret_line, snippet=ret_snip, kind=StepKind.sink),
        ]

    from rowan2.guards import _Foreign, guarded

    repo = Repo(tmp_path)
    foreign = _Foreign(tmp_path, [], [])
    foreign.ensure(["helpers.js"])

    assert guarded(
        repo, make_flow(2, "targetPath", 3, 10, "{ valid: true, resolved }"), "CWE-22", foreign
    )
    assert guarded(repo, make_flow(2, "targetPath", 3, 10, "resolved"), "CWE-22", foreign)
    assert not guarded(
        repo, make_flow(2, "projectRoot", 3, 10, "{ valid: true, resolved }"), "CWE-22", foreign
    )
    assert not guarded(
        repo, make_flow(12, "targetPath", 13, 20, "{ valid: true, resolved }"), "CWE-22", foreign
    )
    assert not guarded(
        repo, make_flow(22, "targetPath", 23, 30, "{ valid: true, resolved }"), "CWE-22", foreign
    )
    assert not guarded(
        repo, make_flow(32, "targetPath", 33, 36, "{ valid: true, resolved }"), "CWE-22", foreign
    )
    assert not guarded(
        repo,
        make_flow(38, "targetPath", 39, 44, "{ valid: false, resolved: targetPath }"),
        "CWE-22",
        foreign,
    )


def test_ts_nested_conditional_resolve_depth_cap(tmp_path):
    # Past depth 8, conditional collapse must fail closed (not treated as abs).
    expr = "path.resolve(root, p)"
    for i in range(10):
        expr = f"c{i} ? path.resolve(p) : ({expr})"
    (tmp_path / "deep.js").write_text(
        'const path = require("path");\n'
        "function deepCheck(root, p) {\n"
        f"  const resolved = {expr};\n"
        "  const normalizedRoot = path.resolve(root) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) return { valid: false };\n"
        "  return { valid: true, resolved };\n"
        "}\n",
        encoding="utf-8",
    )
    from rowan2.guards import _Foreign, guarded

    repo = Repo(tmp_path)
    foreign = _Foreign(tmp_path, [], [])
    foreign.ensure(["deep.js"])
    flow = [
        FlowStep(file="deep.js", line=2, snippet="p", kind=StepKind.source),
        FlowStep(file="deep.js", line=3, snippet="resolved", kind=StepKind.propagate),
        FlowStep(file="deep.js", line=6, snippet="resolved", kind=StepKind.sink),
    ]
    assert not guarded(repo, flow, "CWE-22", foreign)


def test_denylist_url_validator_does_not_suppress_ssrf(tmp_path):
    """Issue #100: a hand-rolled denylist URL validator (urlparse host check)
    must not suppress requests.get(url) as guarded SSRF."""
    (tmp_path / "validator.py").write_text(
        "from urllib.parse import urlparse\n"
        "def validate_url(url: str) -> bool:\n"
        "    parsed = urlparse(url)\n"
        "    if parsed.scheme not in ('http', 'https'):\n"
        "        return False\n"
        "    if not parsed.hostname or parsed.hostname in ('localhost', '127.0.0.1'):\n"
        "        return False\n"
        "    return True\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "import requests\n"
        "from validator import validate_url\n"
        "def safe_get(url: str):\n"
        "    if not validate_url(url):\n"
        "        raise ValueError('blocked')\n"
        "    return requests.get(url)\n",
        encoding="utf-8",
    )
    repo = Repo(tmp_path)
    flow = [
        FlowStep(file="app.py", line=3, snippet="url", kind=StepKind.source),
        FlowStep(file="app.py", line=6, snippet="url", kind=StepKind.sink),
    ]
    assert not guarded(repo, flow, "CWE-918")


def test_go_three_return_assert_url_safe_scan(tmp_path):
    """Issue #11: a Go helper returning (u, ip, error) suppresses SSRF only
    when every non-error return passes a closed-shape check and callers check
    the error slot."""
    (tmp_path / "netguard.go").write_text(
        "package netguard\n\n"
        'import (\n\t"errors"\n\t"net"\n\t"net/http"\n\t"net/url"\n)\n\n'
        'var allowedHosts = map[string]bool{"api.example": true}\n\n'
        "func AssertURLSafe(rawURL string) (*url.URL, net.IP, error) {\n"
        "\tu, err := url.Parse(rawURL)\n"
        "\tif err != nil {\n"
        "\t\treturn nil, nil, err\n"
        "\t}\n"
        "\tif !allowedHosts[u.Hostname()] {\n"
        '\t\treturn nil, nil, errors.New("blocked")\n'
        "\t}\n"
        "\treturn u, net.IP{}, nil\n"
        "}\n\n"
        "func AssertURLUnchecked(rawURL string) (*url.URL, net.IP, error) {\n"
        "\treturn nil, nil, nil\n"
        "}\n\n"
        "func fetchSafe(w http.ResponseWriter, r *http.Request) {\n"
        '\trawURL := r.URL.Query().Get("url")\n'
        "\tif _, _, err := AssertURLSafe(rawURL); err != nil {\n"
        "\t\treturn\n"
        "\t}\n"
        "\thttp.Get(rawURL)\n"
        "}\n\n"
        "func fetchOpen(w http.ResponseWriter, r *http.Request) {\n"
        '\trawURL := r.URL.Query().Get("url")\n'
        "\tif _, _, err := AssertURLUnchecked(rawURL); err != nil {\n"
        "\t\treturn\n"
        "\t}\n"
        "\thttp.Get(rawURL)\n"
        "}\n",
        encoding="utf-8",
    )
    found = scan(tmp_path, load_rules(), cache=False).findings
    assert sorted({(f.sink.file, f.sink.line) for f in found}) == [("netguard.go", 40)]


def test_go_explain_near_misses_survives_helper_call_check(tmp_path):
    """Regression for Wave 10 P1: _ir_near_misses helper callback accepts the
    arity argument so unrelated near-miss diagnostics are not swallowed."""
    (tmp_path / "check.go").write_text(
        "package check\n\n"
        'import (\n\t"net/http"\n\t"regexp"\n)\n\n'
        'var hostRE = regexp.MustCompile("example.com")\n\n'
        "func validate(raw string) error {\n"
        "\treturn nil\n"
        "}\n\n"
        "func fetch(w http.ResponseWriter, r *http.Request) {\n"
        '\traw := r.URL.Query().Get("url")\n'
        "\tif err := validate(raw); err != nil {\n"
        "\t\treturn\n"
        "\t}\n"
        "\tif !hostRE.MatchString(raw) {\n"
        "\t\treturn\n"
        "\t}\n"
        "\thttp.Get(raw)\n"
        "}\n",
        encoding="utf-8",
    )
    from rowan2.guards import explain_near_misses

    finding = Finding(
        rule="go-ssrf.http_input",
        cwe="CWE-918",
        base_severity=Severity.high,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(file="check.go", line=15, snippet="raw", kind=StepKind.source),
            FlowStep(file="check.go", line=22, snippet="raw", kind=StepKind.sink),
        ],
        message="ssrf",
    )
    misses = explain_near_misses(tmp_path, finding)
    assert any(m["kind"] == "unanchored-regex" and m["line"] == 19 for m in misses), misses


@pytest.mark.parametrize(
    ("name", "body", "cwe", "should_suppress"),
    [
        (
            "py_startswith_dash_raise",
            "def f(arg):\n"
            '    if arg.startswith("-"):\n'
            '        raise ValueError("bad")\n'
            '    return run(["git", "log", arg])\n',
            "CWE-88",
            True,
        ),
        (
            "py_lstrip_startswith_dash_raise",
            "def f(arg):\n"
            '    if arg.lstrip().startswith("-"):\n'
            '        raise ValueError("bad")\n'
            '    return run(["git", "log", arg])\n',
            "CWE-88",
            True,
        ),
        (
            "py_not_startswith_dash_sink",
            "def f(arg):\n"
            '    if not arg.startswith("-"):\n'
            '        return run(["git", "log", arg])\n'
            "    return None\n",
            "CWE-88",
            True,
        ),
        (
            "py_index_zero_eq_dash_return",
            "def f(arg):\n"
            '    if arg[0] == "-":\n'
            "        return None\n"
            '    return run(["git", "log", arg])\n',
            "CWE-88",
            True,
        ),
        (
            "py_index_zero_ne_dash_sink",
            "def f(arg):\n"
            '    if arg[0] != "-":\n'
            '        return run(["git", "log", arg])\n'
            "    return None\n",
            "CWE-88",
            True,
        ),
        (
            "py_slice_one_eq_dash_return",
            "def f(arg):\n"
            '    if arg[:1] == "-":\n'
            "        return None\n"
            '    return run(["git", "log", arg])\n',
            "CWE-88",
            True,
        ),
        (
            "py_double_dash_not_safe",
            "def f(arg):\n"
            '    if arg.startswith("--"):\n'
            '        raise ValueError("bad")\n'
            '    return run(["git", "log", arg])\n',
            "CWE-88",
            False,
        ),
        (
            "py_wrong_polarity_not_safe",
            "def f(arg):\n"
            '    if arg.startswith("-"):\n'
            '        return run(["git", "log", arg])\n'
            "    return None\n",
            "CWE-88",
            False,
        ),
        (
            "py_cwe78_not_suppressed_by_dash_check",
            "def f(arg):\n"
            '    if arg.startswith("-"):\n'
            '        raise ValueError("bad")\n'
            '    return run(["git", "log", arg])\n',
            "CWE-78",
            False,
        ),
        (
            "py_dash_fstring_not_suppressed",
            "def f(arg):\n"
            '    if arg.startswith("-"):\n'
            '        raise ValueError("bad")\n'
            '    return run(["git", "log", f"-{arg}"])\n',
            "CWE-88",
            False,
        ),
    ],
)
def test_py_cwe88_leading_dash_guard(tmp_path, name, body, cwe, should_suppress):
    rel = f"{name}.py"
    (tmp_path / rel).write_text(body, encoding="utf-8")
    sink_line = next(i for i, line in enumerate(body.splitlines(), 1) if "run(" in line)
    sink_snip = 'f"-{arg}"' if "fstring" in name else "arg"
    finding = Finding(
        rule=("py-arg-injection" if cwe == "CWE-88" else "py-command-injection") + ".http_input",
        cwe=cwe,
        base_severity=Severity.high,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(file=rel, line=1, snippet="arg", kind=StepKind.source),
            FlowStep(file=rel, line=sink_line, snippet=sink_snip, kind=StepKind.sink),
        ],
        message="test",
    )
    kept, suppressed = filter_guarded(tmp_path, [finding])
    if should_suppress:
        assert suppressed == [finding] and kept == []
    else:
        assert kept == [finding] and suppressed == []


def test_py_cwe88_reassigned_terminator_var_not_suppressed(tmp_path):
    body = (
        "import subprocess\n"
        "def f(ref, a):\n"
        '    cmd = ["git", "log", "--", a]\n'
        '    cmd = ["git", "log", ref]\n'
        "    return subprocess.run(cmd)\n"
    )
    (tmp_path / "reassign.py").write_text(body, encoding="utf-8")
    finding = Finding(
        rule="py-arg-injection.http_input",
        cwe="CWE-88",
        base_severity=Severity.high,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(file="reassign.py", line=2, snippet="ref", kind=StepKind.source),
            FlowStep(file="reassign.py", line=5, snippet="cmd", kind=StepKind.sink),
        ],
        message="test",
    )
    kept, suppressed = filter_guarded(tmp_path, [finding])
    assert kept == [finding] and suppressed == []


@pytest.mark.parametrize(
    ("name", "body", "cwe", "should_suppress"),
    [
        (
            "ts_startswith_dash_throw",
            "function f(arg: string) {\n"
            '  if (arg.startsWith("-")) {\n'
            '    throw new Error("bad");\n'
            "  }\n"
            '  return execFileSync("git", ["log", arg]);\n'
            "}\n",
            "CWE-88",
            True,
        ),
        (
            "ts_not_startswith_dash_sink",
            "function f(arg: string) {\n"
            '  if (!arg.startsWith("-")) {\n'
            '    return execFileSync("git", ["log", arg]);\n'
            "  }\n"
            "  return '';\n"
            "}\n",
            "CWE-88",
            True,
        ),
        (
            "ts_double_dash_not_safe",
            "function f(arg: string) {\n"
            '  if (arg.startsWith("--")) {\n'
            '    throw new Error("bad");\n'
            "  }\n"
            '  return execFileSync("git", ["log", arg]);\n'
            "}\n",
            "CWE-88",
            False,
        ),
        (
            "ts_wrong_polarity_not_safe",
            "function f(arg: string) {\n"
            '  if (arg.startsWith("-")) {\n'
            '    return execFileSync("git", ["log", arg]);\n'
            "  }\n"
            "  return '';\n"
            "}\n",
            "CWE-88",
            False,
        ),
        (
            "ts_cwe78_not_suppressed_by_dash_check",
            "function f(arg: string) {\n"
            '  if (arg.startsWith("-")) {\n'
            '    throw new Error("bad");\n'
            "  }\n"
            '  return execFileSync("git", ["log", arg]);\n'
            "}\n",
            "CWE-78",
            False,
        ),
        (
            "ts_path_resolve_startsWith_dash_not_safe",
            'import path from "path";\n'
            "function f(arg: string) {\n"
            '  if (path.resolve(arg).startsWith("-")) {\n'
            '    throw new Error("bad");\n'
            "  }\n"
            '  return execFileSync("git", ["log", arg]);\n'
            "}\n",
            "CWE-88",
            False,
        ),
    ],
)
def test_ts_cwe88_leading_dash_guard(tmp_path, name, body, cwe, should_suppress):
    rel = f"{name}.ts"
    (tmp_path / rel).write_text(body, encoding="utf-8")
    sink_line = next(i for i, line in enumerate(body.splitlines(), 1) if "execFileSync(" in line)
    finding = Finding(
        rule=("ts-arg-injection" if cwe == "CWE-88" else "ts-command-injection") + ".http_input",
        cwe=cwe,
        base_severity=Severity.high,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(file=rel, line=1, snippet="arg", kind=StepKind.source),
            FlowStep(file=rel, line=sink_line, snippet="arg", kind=StepKind.sink),
        ],
        message="test",
    )
    kept, suppressed = filter_guarded(tmp_path, [finding])
    if should_suppress:
        assert suppressed == [finding] and kept == []
    else:
        assert kept == [finding] and suppressed == []


def test_filter_guarded_records_security_guards_only(tmp_path):
    (tmp_path / "py_guard.py").write_text(
        "ALLOWED = {'a.example'}\n"
        "def fetch(host):\n"
        "    if host not in ALLOWED:\n"
        "        return None\n"
        "    return requests.get(host)\n",
        encoding="utf-8",
    )
    (tmp_path / "ts_guard.ts").write_text(
        'const ALLOWED = new Set(["a.example"]);\n'
        "function fetchHost(host: string) {\n"
        "  if (!ALLOWED.has(host)) return null;\n"
        "  return fetch(host);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "http_body.py").write_text(
        "import requests\n"
        "def f(model):\n"
        '    addr = requests.post("https://fixed.example/api", json={"model": model}).json()["url"]\n'
        "    return requests.get(addr)\n",
        encoding="utf-8",
    )
    (tmp_path / "shadow.py").write_text(
        "from queue import Queue\ndef f(x):\n    requests = Queue()\n    requests.put(x)\n",
        encoding="utf-8",
    )
    (tmp_path / "ts_opts.ts").write_text(
        'import http from "http";\n'
        "function f(p: string) {\n"
        '  return http.request({ hostname: "127.0.0.1", port: 3001, path: "/" + p });\n'
        "}\n",
        encoding="utf-8",
    )
    f_py = _finding("py_guard.py", 2, "host", 5, "host", "CWE-918")
    f_ts = Finding(
        rule="ts-ssrf.http_input",
        cwe="CWE-918",
        base_severity=Severity.high,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(file="ts_guard.ts", line=2, snippet="host", kind=StepKind.source),
            FlowStep(file="ts_guard.ts", line=4, snippet="host", kind=StepKind.sink),
        ],
        message="test",
    )
    f_body = Finding(
        rule="py-ssrf.http_input",
        cwe="CWE-918",
        base_severity=Severity.high,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(file="http_body.py", line=2, snippet="model", kind=StepKind.source),
            FlowStep(
                file="http_body.py",
                line=3,
                snippet='requests.post("https://fixed.example/api", json={"model": model}).json()["url"]',
                kind=StepKind.propagate,
            ),
            FlowStep(file="http_body.py", line=4, snippet="addr", kind=StepKind.sink),
        ],
        message="test",
    )
    f_shadow = _finding("shadow.py", 2, "x", 4, "x", "CWE-918")
    f_ts_opts = Finding(
        rule="ts-ssrf.http_input",
        cwe="CWE-918",
        base_severity=Severity.high,
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(file="ts_opts.ts", line=2, snippet="p", kind=StepKind.source),
            FlowStep(
                file="ts_opts.ts",
                line=3,
                snippet='{ hostname: "127.0.0.1", port: 3001, path: "/" + p }',
                kind=StepKind.sink,
            ),
        ],
        message="test",
    )
    records = []
    kept, suppressed = filter_guarded(
        tmp_path, [f_py, f_ts, f_body, f_shadow, f_ts_opts], guarded_out=records
    )
    assert kept == []
    assert len(suppressed) == 5
    # Only actual security guards are recorded, never FP filters.
    got = [(f.sink.file, kind, gfile, gline) for f, kind, gfile, gline in records]
    assert got == [
        ("py_guard.py", "membership", "py_guard.py", 3),
        ("ts_guard.ts", "membership", "ts_guard.ts", 3),
    ]


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_emits_canonical_guarded_sinks_with_entries(tmp_path):
    from rowan2.schema import to_canonical_json

    (tmp_path / "app.py").write_text(
        "from flask import Flask, request\n"
        "import requests\n"
        "app = Flask(__name__)\n"
        'ALLOWED_HOSTS = {"https://a.example/", "https://b.example/"}\n'
        '@app.route("/fetch")\n'
        "def fetch_url():\n"
        '    url = request.args["url"]\n'
        "    if url not in ALLOWED_HOSTS:\n"
        '        return "no", 400\n'
        "    return requests.get(url, allow_redirects=False).text\n",
        encoding="utf-8",
    )
    (tmp_path / "server.js").write_text(
        'const express = require("express");\n'
        "const app = express();\n"
        'const ALLOWED = new Set(["https://a.example/"]);\n'
        'app.get("/go", (req, res) => {\n'
        "  const url = String(req.query.url);\n"
        "  if (!ALLOWED.has(url)) return res.status(400).end();\n"
        '  return fetch(url, { redirect: "manual" });\n'
        "});\n",
        encoding="utf-8",
    )
    rules = load_rules()
    r1 = scan(tmp_path, rules, cache=False)
    r2 = scan(tmp_path, rules, cache=False)
    assert r1.findings == []
    assert to_canonical_json(r1) == to_canonical_json(r2)
    by_file = {g.sink.file: g for g in r1.guarded_sinks}
    assert sorted(by_file) == ["app.py", "server.js"]
    assert by_file["app.py"].guard_kind == "membership"
    assert by_file["app.py"].guard_line == 8
    assert by_file["app.py"].entries and by_file["app.py"].entries[0].path == "/fetch"
    assert by_file["app.py"].entries[0].methods == ["GET"]
    assert by_file["app.py"].entries[0].field == "url"
    assert by_file["server.js"].guard_kind == "membership"
    assert by_file["server.js"].guard_line == 6
    assert by_file["server.js"].entries == []

    # Single-file scan records guarded_sinks without walking sibling files via entries.attach.
    single = scan(tmp_path / "app.py", rules, cache=False)
    assert single.findings == []
    assert len(single.guarded_sinks) == 1
    assert single.guarded_sinks[0].guard_kind == "membership"
    assert single.guarded_sinks[0].guard_line == 8
    assert single.guarded_sinks[0].entries == []


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_ts_cwe88_var_array_guards(tmp_path):
    (tmp_path / "term.js").write_text(
        'const express = require("express");\n'
        'const { spawn } = require("node:child_process");\n'
        "const app = express();\n"
        'app.get("/ok", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  const args = ["-o", "StrictHostKeyChecking=accept-new", "--", host, "uptime"];\n'
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n",
        encoding="utf-8",
    )
    (tmp_path / "nodash.js").write_text(
        'const express = require("express");\n'
        'const { spawn } = require("node:child_process");\n'
        "const app = express();\n"
        'app.get("/ok", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  if (host.startsWith("-")) return res.status(400).end();\n'
        '  const args = ["-o", "StrictHostKeyChecking=accept-new", host, "uptime"];\n'
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/before-term-guarded", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        "  const other = String(req.query.other);\n"
        '  if (host.startsWith("-")) return res.status(400).end();\n'
        '  const args = [host, "--", other];\n'
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    guarded = {(g.sink.file, g.sink.line): g.guard_kind for g in result.guarded_sinks}
    assert guarded.get(("term.js", 7)) == "option-terminator"
    assert guarded.get(("nodash.js", 8)) == "no-dash"
    assert guarded.get(("nodash.js", 16)) == "no-dash"
    assert result.findings == []


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_ts_cwe88_var_array_escape_and_bypasses(tmp_path):
    (tmp_path / "bad_cases.js").write_text(
        'const express = require("express");\n'
        'const { spawn } = require("node:child_process");\n'
        "const app = express();\n"
        "let outerArgs;\n"
        "function addFlags(a) { return a; }\n"
        'app.get("/before-term", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  const args = ["-o", "x", host, "--", "uptime"];\n'
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/mutated-unshift", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  const args = ["--", host];\n'
        '  args.unshift("-o");\n'
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/mutated-shift", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  const args = ["--", host];\n'
        "  args.shift();\n"
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/mutated-push", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  if (host.startsWith("-")) return res.status(400).end();\n'
        '  const args = ["-o", "x", host];\n'
        "  args.push(String(req.query.extra));\n"
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/mutated-index", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  const args = ["--", "uptime"];\n'
        "  args[0] = host;\n"
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/reassigned", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  let args = ["--", host];\n'
        '  args = ["-o", host];\n'
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/partial-guard", (req, res) => {\n'
        "  const a = String(req.query.a);\n"
        "  const b = String(req.query.b);\n"
        '  if (a.startsWith("-")) return res.status(400).end();\n'
        "  const args = [a, b];\n"
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/template", (req, res) => {\n'
        "  const x = String(req.query.x);\n"
        '  if (x.startsWith("-")) return res.status(400).end();\n'
        "  const args = [`--opt=${x}`];\n"
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/alias-escape", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  const args = ["--", host];\n'
        "  const alias = args;\n"
        '  alias.unshift("-o");\n'
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/delete-elem", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  const args = ["--", host];\n'
        "  delete args[0];\n"
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/helper-escape", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  const args = ["--", host];\n'
        "  addFlags(args);\n"
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/reflect-assign", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  const args = ["--", host];\n'
        '  Object.assign(args, ["-o"]);\n'
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/outer-scope", (req, res) => {\n'
        "  const host = String(req.query.host);\n"
        '  outerArgs = ["--", host];\n'
        '  spawn("ssh", outerArgs);\n'
        '  res.end("ok");\n'
        "});\n"
        'app.get("/neg-int", (req, res) => {\n'
        "  const n = Number(req.query.n);\n"
        "  if (!Number.isInteger(n)) return res.status(400).end();\n"
        "  const args = [String(n)];\n"
        '  spawn("ssh", args);\n'
        '  res.end("ok");\n'
        "});\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    finding_lines = {f.sink.line for f in result.findings if f.sink.file == "bad_cases.js"}
    for line in (9, 16, 23, 31, 38, 45, 53, 60, 68, 75, 82, 89, 95, 102):
        assert line in finding_lines, f"expected bad_cases.js:{line} (got {sorted(finding_lines)})"


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_ts_fspromises_realpath_and_shadowing(tmp_path):
    ok_dir = tmp_path / "ok"
    sh_dir = tmp_path / "shadowed"
    ok_dir.mkdir()
    sh_dir.mkdir()
    (ok_dir / "realpath_ok.js").write_text(
        'const express = require("express");\n'
        'const fs = require("node:fs");\n'
        'const fsPromises = require("node:fs/promises");\n'
        'const path = require("node:path");\n'
        "const app = express();\n"
        'const ROOT = "/srv/data";\n'
        'app.get("/read", async (req, res) => {\n'
        "  const filePath = String(req.query.file);\n"
        "  const real = await fsPromises.realpath(filePath);\n"
        "  const root = await fsPromises.realpath(ROOT);\n"
        "  if (!real.startsWith(root + path.sep)) return res.status(403).end();\n"
        '  res.send(fs.readFileSync(real, "utf8"));\n'
        "});\n",
        encoding="utf-8",
    )
    (sh_dir / "shadowed.js").write_text(
        'const express = require("express");\n'
        'const fs = require("node:fs");\n'
        'const path = require("node:path");\n'
        "const app = express();\n"
        'const ROOT = "/srv/data";\n'
        'app.get("/read", async (req, res) => {\n'
        "  const fsPromises = { realpath: async (p) => p };\n"
        "  const filePath = String(req.query.file);\n"
        "  const real = await fsPromises.realpath(filePath);\n"
        "  const root = await fsPromises.realpath(ROOT);\n"
        "  if (!real.startsWith(root + path.sep)) return res.status(403).end();\n"
        '  res.send(fs.readFileSync(real, "utf8"));\n'
        "});\n",
        encoding="utf-8",
    )
    rules = load_rules()
    r_ok = scan(ok_dir, rules, cache=False)
    r_sh = scan(sh_dir, rules, cache=False)
    assert ("realpath_ok.js", 12) in {(g.sink.file, g.sink.line) for g in r_ok.guarded_sinks}
    assert r_ok.findings == []
    assert ("shadowed.js", 12) in {(f.sink.file, f.sink.line) for f in r_sh.findings}


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_ts_validator_near_miss(tmp_path):
    (tmp_path / "validator_nm.js").write_text(
        'const express = require("express");\n'
        'const fs = require("node:fs");\n'
        "const app = express();\n"
        "function checkAuth(_r) {}\n"
        "function validatePath(p) {\n"
        '  if (p.includes("..")) throw new Error("bad");\n'
        "}\n"
        'app.get("/file", (req, res) => {\n'
        "  checkAuth(req);\n"
        "  const filePath = String(req.query.file);\n"
        "  validatePath(filePath);\n"
        '  res.send(fs.readFileSync(filePath, "utf8"));\n'
        "});\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    nm_findings = [f for f in result.findings if f.sink.file == "validator_nm.js"]
    assert len(nm_findings) == 1
    notes = [s.note for s in nm_findings[0].flow if s.note and "unrecognized-validator" in s.note]
    assert any("validatePath" in n for n in notes)
    assert not any("checkAuth" in n for n in notes)


def test_filter_guarded_and_with_near_misses_respect_deadline(tmp_path):
    from rowan2.guards import with_near_misses

    (tmp_path / "app.py").write_text(
        "import os\ndef f(x):\n    if x != 'ok':\n        return\n    os.system(x)\n",
        encoding="utf-8",
    )
    f = _finding("app.py", 2, "x", 5, "x", "CWE-78")
    kept, suppressed = filter_guarded(tmp_path, [f], deadline=0.0)
    assert kept == [f]
    assert suppressed == []
    assert with_near_misses(tmp_path, [f], deadline=0.0) == [f]


def test_ts_typeof_string_guard_nosql_only(tmp_path):
    (tmp_path / "login.ts").write_text(
        "async function login(email: unknown) {\n"
        '  if (typeof email !== "string") return;\n'
        "  return User.findOne({ email });\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "token.ts").write_text(
        "async function verify(payload: any) {\n"
        '  if (typeof payload.sub !== "string") throw new Error("bad");\n'
        "  return Token.findOne({ user: payload.sub });\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "other.ts").write_text(
        "function readOrQuery(p: unknown) {\n"
        '  if (typeof p !== "string") return;\n'
        "  return run(p);\n"
        "}\n",
        encoding="utf-8",
    )
    f_email = _finding("login.ts", 1, "email", 3, "{ email }", "CWE-943")
    f_sub = _finding("token.ts", 1, "payload", 3, "{ user: payload.sub }", "CWE-943")
    f_indirect = _finding("login.ts", 1, "email", 3, "JSON.parse(email)", "CWE-943")
    f_where = _finding("login.ts", 1, "email", 3, "{ $where: email }", "CWE-943")
    f_computed = _finding("login.ts", 1, "email", 3, "{ [email]: 1 }", "CWE-943")
    f_path = _finding("other.ts", 1, "p", 3, "run(p)", "CWE-22")
    f_sql = _finding("other.ts", 1, "p", 3, "run(p)", "CWE-89")
    kept, suppressed = filter_guarded(
        tmp_path, [f_email, f_sub, f_indirect, f_where, f_computed, f_path, f_sql]
    )
    assert suppressed == [f_email, f_sub]
    assert kept == [f_indirect, f_where, f_computed, f_path, f_sql]


def test_go_no_separators_guard(tmp_path):
    (tmp_path / "safe_contains.go").write_text(
        'package p\nimport ("os"; "path/filepath"; "strings")\n'
        "func f(name string) {\n"
        '    if strings.Contains(name, "..") || strings.ContainsAny(name, `/\\`) { return }\n'
        '    os.Open(filepath.Join("/srv", name))\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "safe_eq_dotdot.go").write_text(
        'package p\nimport ("os"; "path/filepath"; "strings")\n'
        "func f(name string) {\n"
        '    if name == ".." || name != filepath.Base(name) || strings.ContainsAny(name, `/\\`) { return }\n'
        '    os.Open(filepath.Join("/srv", name))\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "unsafe_missing_bs.go").write_text(
        'package p\nimport ("os"; "path/filepath"; "strings")\n'
        "func f(name string) {\n"
        '    if strings.Contains(name, "..") || strings.Contains(name, "/") { return }\n'
        '    os.Open(filepath.Join("/srv", name))\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "unsafe_missing_dotdot.go").write_text(
        'package p\nimport ("os"; "path/filepath"; "strings")\n'
        "func f(name string) {\n"
        "    if name != filepath.Base(name) || strings.ContainsAny(name, `/\\`) { return }\n"
        '    os.Open(filepath.Join("/srv", name))\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "unsafe_collapsed.go").write_text(
        'package p\nimport ("os"; "path/filepath"; "strings")\n'
        "func f(name string) {\n"
        '    if strings.Contains(filepath.Clean(name), "..") || strings.ContainsAny(filepath.Clean(name), `/\\`) { return }\n'
        '    os.Open(filepath.Join("/srv", name))\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "yoda_scheme.go").write_text(
        'package p\nimport ("net/http"; "net/url")\n'
        "func f(raw string) {\n"
        "    u, _ := url.Parse(raw)\n"
        '    if "https" != u.Scheme { return }\n'
        "    http.Get(raw)\n"
        "}\n",
        encoding="utf-8",
    )
    f_ok1 = _finding("safe_contains.go", 3, "name", 5, "name", "CWE-22")
    f_ok2 = _finding("safe_eq_dotdot.go", 3, "name", 5, "name", "CWE-22")
    f_bad1 = _finding("unsafe_missing_bs.go", 3, "name", 5, "name", "CWE-22")
    f_bad2 = _finding("unsafe_missing_dotdot.go", 3, "name", 5, "name", "CWE-22")
    f_bad3 = _finding("unsafe_collapsed.go", 3, "name", 5, "name", "CWE-22")
    f_yoda = _finding("yoda_scheme.go", 2, "raw", 5, "raw", "CWE-918")
    f_sql = _finding("safe_contains.go", 3, "name", 5, "name", "CWE-89")
    kept, suppressed = filter_guarded(
        tmp_path, [f_ok1, f_ok2, f_bad1, f_bad2, f_bad3, f_yoda, f_sql]
    )
    assert suppressed == [f_ok1, f_ok2]
    assert kept == [f_bad1, f_bad2, f_bad3, f_yoda, f_sql]


def test_py_fallback_assignment_guard(tmp_path):
    (tmp_path / "fallback.py").write_text(
        "from django.urls import reverse\n"
        "from django.utils.http import url_has_allowed_host_and_scheme\n"
        "ALLOWED = {'a', 'b'}\n\n"
        "def safe_redirect(next_url, host):\n"
        "    if not next_url or not url_has_allowed_host_and_scheme(next_url, allowed_hosts={host}):\n"
        "        next_url = reverse('home')\n"
        "    return redirect(next_url)\n\n"
        "def safe_allowlist(name):\n"
        "    if name not in ALLOWED:\n"
        "        name = 'default'\n"
        "    return open(name)\n\n"
        "def bad_tainted_fallback(name, other_input):\n"
        "    if name not in ALLOWED:\n"
        "        name = other_input\n"
        "    return open(name)\n\n"
        "def bad_weak_check(next_url):\n"
        "    if not next_url.startswith('/'):\n"
        "        next_url = '/'\n"
        "    return redirect(next_url)\n\n"
        "def bad_reassigned(name, raw):\n"
        "    if name not in ALLOWED:\n"
        "        name = 'default'\n"
        "    name = raw\n"
        "    return open(name)\n\n"
        "def bad_alias(name):\n"
        "    alias = name\n"
        "    if name not in ALLOWED:\n"
        "        name = 'default'\n"
        "    return open(alias)\n",
        encoding="utf-8",
    )
    f_ok1 = _finding("fallback.py", 5, "next_url", 8, "next_url", "CWE-601")
    f_ok2 = _finding("fallback.py", 10, "name", 13, "name", "CWE-22")
    f_bad1 = _finding("fallback.py", 15, "name", 18, "name", "CWE-22")
    f_bad2 = _finding("fallback.py", 20, "next_url", 23, "next_url", "CWE-601")
    f_bad3 = _finding("fallback.py", 25, "name", 29, "name", "CWE-22")
    f_bad4 = _finding("fallback.py", 31, "name", 35, "alias", "CWE-22")
    kept, suppressed = filter_guarded(tmp_path, [f_ok1, f_ok2, f_bad1, f_bad2, f_bad3, f_bad4])
    assert suppressed == [f_ok1, f_ok2]
    assert kept == [f_bad1, f_bad2, f_bad3, f_bad4]


def test_py_normcase_and_join_empty_guard(tmp_path):
    (tmp_path / "normcase_guard.py").write_text(
        "import os\n"
        "from pathlib import Path\n\n"
        "def safe_inline(base_dir, file_path):\n"
        "    real_base = os.path.normcase(os.path.realpath(base_dir))\n"
        "    real_file = os.path.normcase(os.path.realpath(file_path))\n"
        '    if not real_file.startswith(os.path.join(real_base, "")):\n'
        "        raise ValueError('outside')\n"
        "    return open(real_file)\n\n"
        "def safe_prefix_var(base_dir, file_path):\n"
        "    real_base = os.path.realpath(base_dir)\n"
        '    prefix = os.path.join(real_base, "")\n'
        "    real_file = os.path.realpath(file_path)\n"
        "    if not real_file.startswith(prefix):\n"
        "        raise ValueError('outside')\n"
        "    return open(real_file)\n\n"
        "def bad_bare_normcase(base_dir, file_path):\n"
        "    real_base = os.path.realpath(base_dir)\n"
        "    cased = os.path.normcase(file_path)\n"
        '    if not cased.startswith(os.path.join(real_base, "")):\n'
        "        raise ValueError('outside')\n"
        "    return open(cased)\n\n"
        "def bad_join_empty_root(file_path):\n"
        "    real_file = os.path.realpath(file_path)\n"
        '    if not real_file.startswith(os.path.join("", "")):\n'
        "        raise ValueError('outside')\n"
        "    return open(real_file)\n\n"
        "def bad_join_slash_root(file_path):\n"
        "    real_file = os.path.realpath(file_path)\n"
        '    if not real_file.startswith(os.path.join("/", "")):\n'
        "        raise ValueError('outside')\n"
        "    return open(real_file)\n\n"
        "def bad_pathlib_empty(base_dir, file_path):\n"
        "    real_base = os.path.realpath(base_dir)\n"
        "    real_file = os.path.realpath(file_path)\n"
        '    if not real_file.startswith(Path(real_base, "")):\n'
        "        raise ValueError('outside')\n"
        "    return open(real_file)\n",
        encoding="utf-8",
    )
    f_ok1 = _finding("normcase_guard.py", 4, "file_path", 9, "real_file", "CWE-22")
    f_ok2 = _finding("normcase_guard.py", 11, "file_path", 17, "real_file", "CWE-22")
    f_bad1 = _finding("normcase_guard.py", 19, "file_path", 24, "cased", "CWE-22")
    f_bad2 = _finding("normcase_guard.py", 26, "file_path", 30, "real_file", "CWE-22")
    f_bad3 = _finding("normcase_guard.py", 32, "file_path", 36, "real_file", "CWE-22")
    f_bad4 = _finding("normcase_guard.py", 38, "file_path", 43, "real_file", "CWE-22")
    kept, suppressed = filter_guarded(tmp_path, [f_ok1, f_ok2, f_bad1, f_bad2, f_bad3, f_bad4])
    assert suppressed == [f_ok1, f_ok2]
    assert kept == [f_bad1, f_bad2, f_bad3, f_bad4]


def test_ir_dotted_flow_snippet_guard(tmp_path):
    (tmp_path / "dotted_nosql.ts").write_text(
        "function safe(payload: any, db: any) {\n"
        '  if (typeof payload.sub !== "string") {\n'
        "    return null;\n"
        "  }\n"
        "  return db.findOne({ user: payload.sub });\n"
        "}\n\n"
        "function badOtherField(payload: any, db: any) {\n"
        '  if (typeof payload.other !== "string") {\n'
        "    return null;\n"
        "  }\n"
        "  return db.findOne({ user: payload.sub });\n"
        "}\n",
        encoding="utf-8",
    )
    f_ok = _finding("dotted_nosql.ts", 1, "payload.sub", 5, "{ user: payload.sub }", "CWE-943")
    f_bad = _finding("dotted_nosql.ts", 8, "payload.sub", 12, "{ user: payload.sub }", "CWE-943")
    kept, suppressed = filter_guarded(tmp_path, [f_ok, f_bad])
    assert suppressed == [f_ok]
    assert kept == [f_bad]


def test_ir_fallback_assignment_guard(tmp_path):
    (tmp_path / "fallback.ts").write_text(
        'const ALLOWED = ["admin", "viewer"];\n'
        "function safe(role: string) {\n"
        "  if (!ALLOWED.includes(role)) {\n"
        '    role = "viewer";\n'
        "  }\n"
        "  return openFile(role);\n"
        "}\n"
        "function badVar(role: string, otherInput: string) {\n"
        "  if (!ALLOWED.includes(role)) {\n"
        "    role = otherInput;\n"
        "  }\n"
        "  return openFile(role);\n"
        "}\n"
        "function badElse(role: string) {\n"
        "  if (!ALLOWED.includes(role)) {\n"
        '    role = "viewer";\n'
        "  } else {\n"
        "    log(role);\n"
        "  }\n"
        "  return openFile(role);\n"
        "}\n"
        "function badReassigned(role: string, raw: string) {\n"
        "  if (!ALLOWED.includes(role)) {\n"
        '    role = "viewer";\n'
        "  }\n"
        "  role = raw;\n"
        "  return openFile(role);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "fallback.go").write_text(
        "package p\n\n"
        'var allowed = map[string]bool{"admin": true, "viewer": true}\n\n'
        "func safe(role string) {\n"
        "\tif !allowed[role] {\n"
        '\t\trole = "viewer"\n'
        "\t}\n"
        "\topenFile(role)\n"
        "}\n\n"
        "func badVar(role, other string) {\n"
        "\tif !allowed[role] {\n"
        "\t\trole = other\n"
        "\t}\n"
        "\topenFile(role)\n"
        "}\n",
        encoding="utf-8",
    )
    ts_ok = _finding("fallback.ts", 2, "role", 6, "role", "CWE-22")
    ts_b1 = _finding("fallback.ts", 8, "role", 12, "role", "CWE-22")
    ts_b2 = _finding("fallback.ts", 14, "role", 20, "role", "CWE-22")
    ts_b3 = _finding("fallback.ts", 22, "role", 27, "role", "CWE-22")
    go_ok = _finding("fallback.go", 5, "role", 9, "role", "CWE-22")
    go_b1 = _finding("fallback.go", 12, "role", 16, "role", "CWE-22")
    kept, suppressed = filter_guarded(tmp_path, [ts_ok, ts_b1, ts_b2, ts_b3, go_ok, go_b1])
    assert suppressed == [ts_ok, go_ok]
    assert kept == [ts_b1, ts_b2, ts_b3, go_b1]


def test_wave10_guard_soundness_regressions(tmp_path):
    # C1: block-scoped fallback declarations in TS and Go must stay reported.
    (tmp_path / "shadow_fallback.ts").write_text(
        'const ALLOWED = ["home"];\n'
        "function bad(next: string) {\n"
        "  if (!ALLOWED.includes(next)) {\n"
        '    const next = "/safe";\n'
        "  }\n"
        "  return res.redirect(next);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "shadow_fallback.go").write_text(
        "package p\n\n"
        'var allowed = map[string]bool{"home": true}\n\n'
        "func bad(next string) {\n"
        "\tif !allowed[next] {\n"
        '\t\tnext := "/safe"\n'
        "\t\t_ = next\n"
        "\t}\n"
        "\tredirect(next)\n"
        "}\n",
        encoding="utf-8",
    )
    # C6 + H10: Python realpath(ROOT) with ROOT="/", shadowed join(), drive-only "C:".
    (tmp_path / "py_soundness.py").write_text(
        "import os\n"
        "from django.urls import reverse\n"
        'ROOT = "/"\n'
        'DRIVE = "C:"\n\n'
        "def bad_root_const(name):\n"
        "    base = os.path.realpath(ROOT)\n"
        '    prefix = os.path.join(base, "")\n'
        "    p = os.path.realpath(name)\n"
        "    if not p.startswith(prefix):\n"
        "        return None\n"
        "    return open(p)\n\n"
        "def bad_root_lit(name):\n"
        '    base = os.path.realpath("/")\n'
        "    p = os.path.realpath(name)\n"
        "    if not p.startswith(base + os.sep):\n"
        "        return None\n"
        "    return open(p)\n\n"
        "def bad_shadow_join(base_dir, name):\n"
        "    def join(a, b):\n"
        "        return a + b\n"
        "    base = os.path.realpath(base_dir)\n"
        "    p = os.path.realpath(name)\n"
        '    if not p.startswith(join(base, "")):\n'
        "        return None\n"
        "    return open(p)\n\n"
        "def bad_drive(name):\n"
        "    p = os.path.realpath(name)\n"
        '    if not p.startswith(os.path.join(DRIVE, "")):\n'
        "        return None\n"
        "    return open(p)\n\n"
        "def bad_redirect_transitive(target):\n"
        "    alias = target\n"
        "    if not target:\n"
        "        target = reverse(alias)\n"
        "    return redirect(target)\n",
        encoding="utf-8",
    )
    # H9: TS NoSQL unicode escape and object spread must stay reported.
    (tmp_path / "nosql_bypass.ts").write_text(
        "function badEscape(x: any, db: any) {\n"
        '  if (typeof x !== "string") return null;\n'
        '  return db.findOne({ "\\u0024where": x });\n'
        "}\n"
        "function badSpread(x: any, db: any) {\n"
        '  if (typeof x !== "string") return null;\n'
        "  return db.findOne({ ...x });\n"
        "}\n",
        encoding="utf-8",
    )
    findings = [
        _finding("shadow_fallback.ts", 2, "next", 6, "next", "CWE-601"),
        _finding("shadow_fallback.go", 5, "next", 10, "next", "CWE-601"),
        _finding("py_soundness.py", 6, "name", 12, "p", "CWE-22"),
        _finding("py_soundness.py", 14, "name", 19, "p", "CWE-22"),
        _finding("py_soundness.py", 21, "name", 29, "p", "CWE-22"),
        _finding("py_soundness.py", 31, "name", 35, "p", "CWE-22"),
        _finding("py_soundness.py", 37, "target", 41, "target", "CWE-601"),
        _finding("nosql_bypass.ts", 1, "x", 3, '{ "\\u0024where": x }', "CWE-943"),
        _finding("nosql_bypass.ts", 5, "x", 7, "{ ...x }", "CWE-943"),
    ]
    kept, suppressed = filter_guarded(tmp_path, findings)
    assert suppressed == []
    assert kept == findings


def test_redirect_fixed_prefix_rejects_tainted_base(tmp_path):
    from rowan2 import scan as scan_mod
    from rowan2.rules import load_rules

    (tmp_path / "app.py").write_text(
        "from flask import Flask, redirect, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/bad1')\n"
        "def bad1():\n"
        "    base = request.args.get('base')\n"
        "    x = request.args.get('x')\n"
        "    return redirect(base + '/a' + x)\n"
        "@app.route('/bad2')\n"
        "def bad2():\n"
        "    x = request.args.get('x')\n"
        "    return redirect('/' + '/a' + x)\n"
        "@app.route('/bad3')\n"
        "def bad3():\n"
        "    x = request.args.get('x')\n"
        "    return redirect(x + '/orders/')\n"
        "@app.route('/ok1')\n"
        "def ok1():\n"
        "    x = request.args.get('x')\n"
        "    return redirect('/orders/' + x)\n"
        "@app.route('/ok2')\n"
        "def ok2():\n"
        "    x = request.args.get('x')\n"
        "    return redirect('/orders/' + x + '/view')\n",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        "export function bad1(req: any, res: any) {\n"
        "  const base = req.query.base;\n"
        "  const x = req.query.x;\n"
        "  res.redirect(base + '/a' + x);\n"
        "}\n"
        "export function bad2(req: any, res: any) {\n"
        "  const x = req.query.x;\n"
        "  res.redirect('/' + '/a' + x);\n"
        "}\n"
        "export function bad3(req: any, res: any) {\n"
        "  const x = req.query.x;\n"
        "  res.redirect(x + '/orders/');\n"
        "}\n"
        "export function ok1(req: any, res: any) {\n"
        "  const x = req.query.x;\n"
        "  res.redirect('/orders/' + x);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "app.go").write_text(
        "package main\n"
        'import "net/http"\n'
        "func bad1(w http.ResponseWriter, r *http.Request) {\n"
        '    base := r.URL.Query().Get("base")\n'
        '    x := r.URL.Query().Get("x")\n'
        '    http.Redirect(w, r, base+"/a"+x, 302)\n'
        "}\n"
        "func bad2(w http.ResponseWriter, r *http.Request) {\n"
        '    x := r.URL.Query().Get("x")\n'
        '    http.Redirect(w, r, "/"+"/a"+x, 302)\n'
        "}\n"
        "func bad3(w http.ResponseWriter, r *http.Request) {\n"
        '    x := r.URL.Query().Get("x")\n'
        '    http.Redirect(w, r, x+"/orders/", 302)\n'
        "}\n"
        "func ok1(w http.ResponseWriter, r *http.Request) {\n"
        '    x := r.URL.Query().Get("x")\n'
        '    http.Redirect(w, r, "/orders/"+x, 302)\n'
        "}\n",
        encoding="utf-8",
    )
    res = scan_mod.scan(tmp_path, load_rules())
    by_file = {}
    for f in res.findings:
        if f.cwe == "CWE-601":
            by_file.setdefault(f.sink.file, []).append(f.sink.line)
    assert sorted(by_file.get("app.py", [])) == [7, 11, 15]
    assert sorted(by_file.get("app.ts", [])) == [4, 8, 12]
    assert sorted(by_file.get("app.go", [])) == [6, 10, 14]


def test_ts_traversal_regex_guard_and_bypasses(tmp_path):
    from rowan2 import scan as scan_mod
    from rowan2.rules import load_rules

    (tmp_path / "app.ts").write_text(
        'import fs from "fs";\n'
        'import path from "path";\n'
        'import express from "express";\n'
        "const app = express();\n"
        'app.get("/safe", (req, res) => {\n'
        "  const teamId = String(req.query.teamId);\n"
        "  if (/[/\\\\]|\\.\\./.test(teamId)) return res.status(400).end();\n"
        '  res.send(fs.readFileSync(path.join("/srv", teamId, "template.json"), "utf8"));\n'
        "});\n"
        'app.get("/bad-global", (req, res) => {\n'
        "  const teamId = String(req.query.teamId);\n"
        "  if (/[/\\\\]|\\.\\./g.test(teamId)) return res.status(400).end();\n"
        '  res.send(fs.readFileSync(path.join("/srv", teamId, "template.json"), "utf8"));\n'
        "});\n"
        'app.get("/bad-no-dotdot", (req, res) => {\n'
        "  const teamId = String(req.query.teamId);\n"
        "  if (/[/\\\\]/.test(teamId)) return res.status(400).end();\n"
        '  res.send(fs.readFileSync(path.join("/srv", teamId, "template.json"), "utf8"));\n'
        "});\n"
        'app.get("/bad-anchored", (req, res) => {\n'
        "  const teamId = String(req.query.teamId);\n"
        "  if (/^[/\\\\]|\\.\\./.test(teamId)) return res.status(400).end();\n"
        '  res.send(fs.readFileSync(path.join("/srv", teamId, "template.json"), "utf8"));\n'
        "});\n",
        encoding="utf-8",
    )
    res = scan_mod.scan(tmp_path, load_rules(), cache=False)
    lines = sorted(f.sink.line for f in res.findings if f.cwe == "CWE-22")
    assert lines == [13, 18, 23]


def test_ts_set_object_values_flat_and_array_from(tmp_path):
    from rowan2 import scan as scan_mod
    from rowan2.rules import load_rules

    (tmp_path / "app.ts").write_text(
        'import fs from "fs";\n'
        'import path from "path";\n'
        'import express from "express";\n'
        'const GROUPS = { a: ["x", "y"], b: ["z"] };\n'
        "const LIBS = new Set(Object.values(GROUPS).flat());\n"
        "export const SHAPE_LIBRARY_GROUPS: Record<string, readonly string[]> = {\n"
        '  Net: ["cisco", "k8s"],\n'
        '  Icons: ["webicons"],\n'
        "};\n"
        "export const SHAPE_LIBRARY_LIST = Object.entries(SHAPE_LIBRARY_GROUPS)\n"
        "  .map(([g, names]) => `- ${g}: ${names.join(', ')}`)\n"
        '  .join("\\n");\n'
        "const EXPORTED_SRC_LIBS = new Set(Object.values(SHAPE_LIBRARY_GROUPS).flat());\n"
        'const EXP_GROUPS = { a: ["ok"] };\n'
        "export const EXP_LIBS = new Set(Object.values(EXP_GROUPS).flat());\n"
        'const MUT_GROUPS = { a: ["ok"] };\n'
        'Object.entries(MUT_GROUPS).forEach(([, v]) => v.push("evil"));\n'
        "const MUT_LIBS = new Set(Object.values(MUT_GROUPS).flat());\n"
        "declare function mutate(x: unknown): void;\n"
        'const ESC_GROUPS = { a: ["ok"] };\n'
        "mutate(ESC_GROUPS);\n"
        "const ESC_LIBS = new Set(Object.values(ESC_GROUPS).flat());\n"
        "const app = express();\n"
        'app.get("/safe", (req, res) => {\n'
        "  const lib = String(req.query.lib);\n"
        "  if (!LIBS.has(lib)) return res.status(400).json(Array.from(LIBS));\n"
        '  res.send(fs.readFileSync(path.join("/srv/libs", `${lib}.md`), "utf8"));\n'
        "});\n"
        'app.get("/safe-exported-src", (req, res) => {\n'
        "  const lib = String(req.query.lib);\n"
        "  if (!EXPORTED_SRC_LIBS.has(lib)) return res.status(400).json(Array.from(EXPORTED_SRC_LIBS));\n"
        '  res.send(fs.readFileSync(path.join("/srv/libs", `${lib}.md`), "utf8"));\n'
        "});\n"
        'app.get("/vuln-exported-set", (req, res) => {\n'
        "  const lib = String(req.query.lib);\n"
        "  if (!EXP_LIBS.has(lib)) return res.status(400).end();\n"
        '  res.send(fs.readFileSync(path.join("/srv/libs", `${lib}.md`), "utf8"));\n'
        "});\n"
        'app.get("/vuln-mutated", (req, res) => {\n'
        "  const lib = String(req.query.lib);\n"
        "  if (!MUT_LIBS.has(lib)) return res.status(400).end();\n"
        '  res.send(fs.readFileSync(path.join("/srv/libs", `${lib}.md`), "utf8"));\n'
        "});\n"
        'app.get("/vuln-escaped", (req, res) => {\n'
        "  const lib = String(req.query.lib);\n"
        "  if (!ESC_LIBS.has(lib)) return res.status(400).end();\n"
        '  res.send(fs.readFileSync(path.join("/srv/libs", `${lib}.md`), "utf8"));\n'
        "});\n",
        encoding="utf-8",
    )
    res = scan_mod.scan(tmp_path, load_rules(), cache=False)
    lines = sorted(f.sink.line for f in res.findings if f.cwe == "CWE-22")
    assert lines == [37, 42, 47]


def test_py_fixed_key_dict_unpack_guard_and_bypasses():
    import ast

    from rowan2.guards import _is_fixed_key_dict_unpack

    def check(src: str, var: str, line: int) -> bool:
        tree = ast.parse(src)
        return _is_fixed_key_dict_unpack(tree.body[0], var, line)

    assert check(
        "def f(a, b):\n    params = {'name': a, 'bio': b}\n    return User(**params)\n",
        "params",
        3,
    )
    multi = (
        "def f(kind, a, b):\n"
        "    params = {'name': a, 'bio': b}\n"
        "    if kind == 'a':\n"
        "        return SvcA(**params)\n"
        "    elif kind == 'b':\n"
        "        return SvcB(**params)\n"
    )
    assert check(multi, "params", 4)
    assert check(multi, "params", 6)
    assert not check(
        "def f(kind, a, b):\n"
        "    params = {'name': a, 'bio': b}\n"
        "    if kind == 'a':\n"
        "        helper(params)\n"
        "    return SvcB(**params)\n",
        "params",
        5,
    )
    assert not check(
        "def f(a):\n    params = {'is_admin': a}\n    return User(**params)\n",
        "params",
        3,
    )
    assert not check(
        "def f(body):\n    params = {**body, 'name': 'ok'}\n    return User(**params)\n",
        "params",
        3,
    )
    assert not check(
        "def f(k, v):\n    params = {'name': 'ok'}\n    params[k] = v\n    return User(**params)\n",
        "params",
        4,
    )
    assert not check(
        "def f(other):\n"
        "    params = {'name': 'ok'}\n"
        "    params.update(other)\n"
        "    return User(**params)\n",
        "params",
        4,
    )


def test_ts_crossfile_multi_param_join_helper_and_bypasses(tmp_path):
    from rowan2 import scan as scan_mod
    from rowan2.rules import load_rules

    (tmp_path / "app.ts").write_text(
        'import express from "express";\n'
        'import { writeFileSync } from "node:fs";\n'
        'import path from "node:path";\n'
        "function templateFilePath(dir: string, instanceId: string, teamId: string): string {\n"
        "  if (/[/\\\\]|\\.\\./.test(teamId)) {\n"
        '    throw new Error("invalid team_id");\n'
        "  }\n"
        '  return path.join(dir, instanceId, teamId, "template.json");\n'
        "}\n"
        "function templateWithLocal(dir: string, teamId: string, extra: string): string {\n"
        "  const copy = extra;\n"
        "  if (/[/\\\\]|\\.\\./.test(teamId)) {\n"
        '    throw new Error("invalid team_id");\n'
        "  }\n"
        '  return path.join(dir, copy, teamId, "template.json");\n'
        "}\n"
        "function templateDecoded(dir: string, teamId: string): string {\n"
        "  if (/[/\\\\]|\\.\\./.test(teamId)) {\n"
        '    throw new Error("invalid team_id");\n'
        "  }\n"
        '  return path.join(dir, decodeURIComponent(teamId), "template.json");\n'
        "}\n"
        "const app = express();\n"
        'app.post("/safe", (req, res) => {\n'
        "  const teamId = String(req.body.teamId);\n"
        '  const fp = templateFilePath("/var/data", "inst1", teamId);\n'
        '  writeFileSync(fp, "ok", "utf8");\n'
        "  res.end();\n"
        "});\n"
        'app.post("/both", (req, res) => {\n'
        "  const dir = String(req.body.dir);\n"
        "  const teamId = String(req.body.teamId);\n"
        '  const fp = templateFilePath(dir, "inst1", teamId);\n'
        '  writeFileSync(fp, "ok", "utf8");\n'
        "  res.end();\n"
        "});\n"
        'app.post("/local", (req, res) => {\n'
        "  const teamId = String(req.body.teamId);\n"
        "  const extra = String(req.body.extra);\n"
        '  const fp = templateWithLocal("/var/data", teamId, extra);\n'
        '  writeFileSync(fp, "ok", "utf8");\n'
        "  res.end();\n"
        "});\n"
        'app.post("/decoded", (req, res) => {\n'
        "  const teamId = String(req.body.teamId);\n"
        '  const fp = templateDecoded("/var/data", teamId);\n'
        '  writeFileSync(fp, "ok", "utf8");\n'
        "  res.end();\n"
        "});\n",
        encoding="utf-8",
    )
    res = scan_mod.scan(tmp_path, load_rules(), cache=False)
    hits = sorted((f.sink.line, f.flow[0].line) for f in res.findings if f.cwe == "CWE-22")
    # /safe (sink line 27): 0 findings.
    # /both (sink line 34): dir (line 31) kept, teamId (line 32) dropped.
    # /local (sink line 41): teamId (line 38) and extra (line 39) kept (local var in join).
    # /decoded (sink line 47): teamId (line 45) kept (decodeURIComponent in sink snippet).
    assert hits == [(34, 31), (41, 38), (41, 39), (47, 45)]


def test_py_pathlib_chained_and_resolve_containment_helpers(tmp_path):
    from rowan2 import guards
    from rowan2 import scan as scan_mod
    from rowan2.rules import load_rules

    assert guards._sink_direct("str(path.resolve())", "path")
    assert guards._sink_direct("str(path)", "path")
    assert not guards._sink_direct("os.path.join(BASE, path)", "path")

    (tmp_path / "app.py").write_text(
        "from pathlib import Path\n"
        "from flask import request\n"
        "BASE = Path('/srv/notes')\n"
        "class Store:\n"
        "    def __init__(self, d: Path):\n"
        "        self.tool_results_dir = d\n"
        "    def safe_path(self, output: str):\n"
        "        candidate = output.removeprefix('prefix:')\n"
        "        if not candidate:\n"
        "            return None\n"
        "        path = Path(candidate)\n"
        "        if (not path.resolve().is_relative_to(self.tool_results_dir.resolve())\n"
        "                or not path.is_file()):\n"
        "            return None\n"
        "        return str(path)\n"
        "    def unsafe_path(self, output: str):\n"
        "        path = Path(output)\n"
        "        if not path.is_file():\n"
        "            return None\n"
        "        return str(path)\n"
        "    def preview_safe(self):\n"
        "        saved = self.safe_path(request.args.get('o', ''))\n"
        "        if saved:\n"
        "            return Path(saved).open(encoding='utf-8').read()\n"
        "    def preview_unsafe(self):\n"
        "        saved = self.unsafe_path(request.args.get('o', ''))\n"
        "        if saved:\n"
        "            return Path(saved).open(encoding='utf-8').read()\n"
        "def vuln_reassigned_chained():\n"
        "    p = Path(request.args['f']).expanduser().resolve()\n"
        "    p = request.args['obj']\n"
        "    return open(BASE / p.stem).read()\n"
        "def vuln_nested_sink_chained():\n"
        "    return Path(open(request.args['f']).read()).expanduser().resolve().stem\n",
        encoding="utf-8",
    )
    res = scan_mod.scan(tmp_path, load_rules(), cache=False)
    lines = sorted(f.sink.line for f in res.findings if f.cwe == "CWE-22")
    assert 24 not in lines
    assert 28 in lines
    assert 32 in lines
    assert 34 in lines


def test_py_ssrf_isdigit_in_url_path_after_base_is_guarded(tmp_path):
    from rowan2 import scan as scan_mod
    from rowan2.rules import load_rules
    (tmp_path / "app.py").write_text(
        "import httpx\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "BASE = 'https://orders.example.com/v1'\n"
        "@app.get('/orders/{order_id}')\n"
        "async def get_order(order_id: str):\n"
        "    if not order_id.isdigit():\n"
        "        raise ValueError('bad')\n"
        "    async with httpx.AsyncClient() as client:\n"
        "        return await client.get(f\"{BASE.rstrip('/')}/orders/{order_id}\")\n"
        "@app.get('/raw/{host}')\n"
        "async def get_raw(host: str):\n"
        "    if not host.isdigit():\n"
        "        raise ValueError('bad')\n"
        "    async with httpx.AsyncClient() as client:\n"
        "        return await client.get(f'http://{host}/api')\n",
        encoding="utf-8",
    )
    res = scan_mod.scan(tmp_path, load_rules(), cache=False)
    ssrf_lines = sorted(f.sink.line for f in res.findings if f.rule.startswith("py-ssrf."))
    assert 10 not in ssrf_lines
    assert 16 in ssrf_lines


def test_py_ssrf_follow_redirects_dynamic_url_flagged(tmp_path):
    from rowan2 import scan as scan_mod
    from rowan2.rules import load_rules
    (tmp_path / "web.py").write_text(
        "import httpx\n"
        "async def fetch_dynamic(url: str) -> str:\n"
        "    async with httpx.AsyncClient() as client:\n"
        "        return (await client.get(url, follow_redirects=True)).text\n"
        "async def fetch_safe(url: str) -> str:\n"
        "    async with httpx.AsyncClient() as client:\n"
        "        return (await client.get(url, follow_redirects=False)).text\n",
        encoding="utf-8",
    )
    res = scan_mod.scan(tmp_path, load_rules(), cache=False)
    redir_lines = sorted(f.sink.line for f in res.findings if f.rule == "py-ssrf-follow-redirects")
    assert redir_lines == [4]
