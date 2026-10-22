"""Tests for the v2 MCP oracle (rowan2.mcp_server).

The tools are plain functions returning JSON text, so they are called directly;
only the registration test needs the optional mcp package.
"""

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from rowan2 import mcp_server, opengrep
from rowan2.schema import EvidenceTier, Finding, FlowStep, ScanResult, SourceKind, StepKind

COMMAND_DIR = Path(__file__).parent / "fixtures" / "rules" / "command"

needs_opengrep = pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")

MULTILINE = """\
import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system(
        "ping -c 1 "
        + host
    )
"""


def _line_of(path: Path, needle: str) -> int:
    lines = path.read_text(encoding="utf-8").splitlines()
    return next(i for i, text in enumerate(lines, 1) if needle in text)


def _call(tool, *args) -> dict:
    text = tool(*args)
    assert text.endswith("\n")
    return json.loads(text)


@pytest.fixture(autouse=True)
def _empty_cache():
    mcp_server._CACHE.clear()
    yield
    mcp_server._CACHE.clear()


def _make_layout(base: Path) -> tuple[Path, Path]:
    """A repo with one vulnerable and one safe file, a multi-line sink, and a
    symlink that escapes to a vulnerable file outside it."""
    repo = base / "repo"
    outside = base / "outside"
    repo.mkdir()
    outside.mkdir()
    for name in ("http_flask_os_system.py", "safe_list_form.py"):
        shutil.copy(COMMAND_DIR / name, repo / name)
    (repo / "multiline.py").write_text(MULTILINE, encoding="utf-8")
    shutil.copy(COMMAND_DIR / "http_flask_os_system.py", outside / "secret.py")
    (repo / "link.py").symlink_to(outside / "secret.py")
    return repo, outside


@pytest.fixture
def layout(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    return _make_layout(tmp_path)


@pytest.fixture(scope="module")
def _scanned_once(tmp_path_factory):
    """One real scan shared by the module; each test gets a fresh copy of the cache."""
    base = tmp_path_factory.mktemp("mcp")
    repo, outside = _make_layout(base)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("ROWAN_MCP_ROOTS", str(base))
        summary = _call(mcp_server.scan, str(repo))
    cache = dict(mcp_server._CACHE)
    mcp_server._CACHE.clear()
    return base, repo, outside, summary, cache


@pytest.fixture
def scanned(_scanned_once, monkeypatch):
    base, repo, outside, summary, cache = _scanned_once
    assert "error" not in summary, summary
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(base))
    mcp_server._CACHE.update(cache)
    return repo, outside, summary


@needs_opengrep
def test_scan_returns_a_summary_never_the_findings(scanned):
    repo, _, summary = scanned
    assert "findings" not in summary
    assert not any(isinstance(v, list) and v and isinstance(v[0], dict) for v in summary.values())
    assert summary["finding_count"] >= 2
    assert sum(summary["by_severity"].values()) == summary["finding_count"]
    assert sum(summary["by_evidence_tier"].values()) == summary["finding_count"]
    assert set(summary["coverage_gaps"]["python"]) >= {
        "files_failed",
        "calls_unresolved",
        "bounds_hit",
    }
    # Same repo, same bytes: served from the cache and byte-identical.
    assert mcp_server.scan(str(repo)) == mcp_server.scan(str(repo))


@needs_opengrep
def test_check_flow_hit_on_vulnerable_line(scanned):
    repo, _, _ = scanned
    line = _line_of(repo / "http_flask_os_system.py", "os.system")
    for file in ("http_flask_os_system.py", str(repo / "http_flask_os_system.py")):
        answer = _call(mcp_server.check_flow, file, line)
        assert answer["flow_found"] is True
        assert answer["file_fully_analyzed"] is True
        flow = answer["flows"][0]
        assert flow["evidence_tier"] == "taint-flow"
        assert flow["source_kind"] == "http_input"
        assert flow["flow"][-1]["line"] == line
        assert "severity" in flow and "assumptions" in flow


@needs_opengrep
def test_check_flow_hit_anywhere_in_a_multiline_statement(scanned):
    repo, _, _ = scanned
    answer = _call(mcp_server.check_flow, "multiline.py", _line_of(repo / "multiline.py", "+ host"))
    assert answer["flow_found"] is True


@needs_opengrep
def test_check_flow_miss_on_safe_line(scanned):
    repo, _, _ = scanned
    line = _line_of(repo / "safe_list_form.py", "subprocess.run")
    answer = _call(mcp_server.check_flow, "safe_list_form.py", line)
    assert answer["flow_found"] is False
    assert answer["flows"] == []
    assert answer["file_fully_analyzed"] is True
    assert "No flow found" in answer["answer"]


@needs_opengrep
def test_check_flow_refuses_paths_outside_the_root(scanned):
    repo, outside, _ = scanned
    for file in (
        "../outside/secret.py",
        str(outside / "secret.py"),
        "link.py",
        str(repo / "link.py"),
    ):
        answer = _call(mcp_server.check_flow, file, 11)
        assert "error" in answer, file
        assert "flows" not in answer


@needs_opengrep
def test_check_flow_refuses_a_file_changed_since_the_scan(scanned):
    repo, _, _ = scanned
    path = repo / "safe_list_form.py"
    original = path.read_text(encoding="utf-8")
    path.write_text(original + "\n# edited\n", encoding="utf-8")
    try:
        answer = _call(mcp_server.check_flow, "safe_list_form.py", 1)
    finally:
        path.write_text(original, encoding="utf-8")
    assert "call scan again" in answer["error"]


@needs_opengrep
def test_explain_round_trip(scanned):
    repo, _, _ = scanned
    line = _line_of(repo / "http_flask_os_system.py", "os.system")
    flow = _call(mcp_server.check_flow, "http_flask_os_system.py", line)["flows"][0]
    explained = _call(mcp_server.explain, flow["id"])
    assert explained["proven"] is True
    assert explained["finding"] == flow
    assert "error" in _call(mcp_server.explain, "0000000000000000")


@needs_opengrep
def test_coverage_reports_the_cached_scan(scanned):
    repo, _, _ = scanned
    doc = _call(mcp_server.coverage)
    entry = doc["scans"][str(repo.resolve())]
    assert entry["languages"]["python"]["files_failed"] == 0
    assert "symlinks" in entry["not_analyzed"]


def test_check_flow_before_scan_says_call_scan(layout):
    repo, _ = layout
    for file in (str(repo / "safe_list_form.py"), "safe_list_form.py"):
        answer = _call(mcp_server.check_flow, file, 1)
        assert "call scan" in answer["error"]
    assert "call scan" in _call(mcp_server.coverage)["error"]
    assert "error" in _call(mcp_server.explain, "0000000000000000")


def test_scan_refuses_targets_outside_the_allowed_roots(layout, monkeypatch):
    repo, outside = layout
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(repo))
    assert "outside the allowed roots" in _call(mcp_server.scan, str(outside))["error"]
    (repo / "escape").symlink_to(outside)
    assert "outside the allowed roots" in _call(mcp_server.scan, str(repo / "escape"))["error"]
    assert mcp_server._CACHE == {}


def test_scan_refuses_an_interpreter_inside_the_repo(layout):
    repo, _ = layout
    fake = repo / "python"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    assert "inside the scanned repo" in _call(mcp_server.scan, str(repo), str(fake))["error"]


def _finding(tier: EvidenceTier, line: int) -> Finding:
    return Finding(
        rule="py-command-injection",
        cwe="CWE-78",
        base_severity="high",
        evidence_tier=tier,
        source_kind=SourceKind.http_input if tier == EvidenceTier.taint_flow else None,
        flow=[
            FlowStep(file="app.py", line=line, snippet=f"os.system(x{line})", kind=StepKind.sink)
        ],
        message="shell command from input",
    )


def test_check_flow_labels_pattern_only_findings_unproven(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    app = tmp_path / "app.py"
    app.write_text("import os\nos.system(x2)\nos.system(x3)\n", encoding="utf-8")
    result = ScanResult(
        engine_version="test",
        rules_version="test",
        input_hash="0" * 64,
        findings=[_finding(EvidenceTier.pattern_only, 2), _finding(EvidenceTier.taint_flow, 3)],
    )
    mcp_server._CACHE[tmp_path.resolve()] = mcp_server._Cached(
        result, mcp_server._hash_files(tmp_path.resolve(), {"python"}), None
    )
    answer = _call(mcp_server.check_flow, "app.py", 2)
    assert answer["flow_found"] is False
    assert answer["flows"] == []
    assert answer["unproven"][0]["evidence_tier"] == "pattern-only"
    pattern_id = answer["unproven"][0]["id"]
    assert _call(mcp_server.explain, pattern_id)["proven"] is False
    assert _call(mcp_server.check_flow, "app.py", 3)["flow_found"] is True


@pytest.mark.skipif(importlib.util.find_spec("mcp") is None, reason="mcp extra not installed")
def test_tools_register_over_mcp():
    import asyncio

    tools = asyncio.run(mcp_server.build_server().list_tools())
    assert sorted(t.name for t in tools) == ["check_flow", "coverage", "explain", "scan"]


@needs_opengrep
def test_coverage_with_a_model_file_in_the_repo(layout):
    repo, _ = layout
    # A protocol-0 pickle that would call os.system: a model file, never executed.
    (repo / "weights.pkl").write_bytes(b"(S'echo pwned'\nios\nsystem\n.")
    summary = _call(mcp_server.scan, str(repo))
    assert "error" not in summary, summary
    doc = _call(mcp_server.coverage)
    entry = doc["scans"][str(repo.resolve())]
    assert entry["languages"]["models"]["files_parsed"] == 1
