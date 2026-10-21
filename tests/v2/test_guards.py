"""Tests for the v2 guard check (rowan2.guards).

Most findings are built by hand from tests/v2/fixtures/guards/cases.py so the
dominance and shape logic is tested without Opengrep. One test runs Opengrep on
the py_agent_cases fixed and vulnerable twins."""

import ast
import re
import shutil
from pathlib import Path

import pytest

from rowan2 import opengrep
from rowan2.guards import filter_guarded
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
        rule="py-path-traversal.tool_param" if cwe == "CWE-22" else "py-ssrf.tool_param",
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


def _cases() -> dict[str, Finding]:
    """One finding per guarded_*/kept_* function: the first parameter is the
    source and the `# sink: <expr>` line is the sink. Names with `_path_` are
    path traversal (CWE-22) findings, the rest SSRF."""
    text = (FIXTURES / CASES).read_text(encoding="utf-8")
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
        cases[func.name] = _finding(CASES, func.lineno, func.args.args[0].arg, line, expr, cwe)
    return cases


CASE_FINDINGS = _cases()


@pytest.mark.parametrize("name", sorted(CASE_FINDINGS))
def test_case(name):
    kept, suppressed = filter_guarded(FIXTURES, [CASE_FINDINGS[name]])
    if name.startswith("guarded_"):
        assert suppressed == [CASE_FINDINGS[name]] and kept == []
    else:
        assert kept == [CASE_FINDINGS[name]] and suppressed == []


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
    read and workbook fixes check the path inside a helper function, which this
    check does not follow, so those findings stay until helper summaries land."""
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
