"""Tests for the v2 MCP oracle (rowan2.mcp_server).

The tools are plain functions returning JSON text, so they are called directly;
only the registration test needs the optional mcp package.
"""

import importlib.util
import json
import os
import shutil
import time
from pathlib import Path

import pytest

from rowan2 import deps, guards, mcp_server, opengrep, resolve_ts
from rowan2.schema import (
    EvidenceTier,
    Finding,
    FlowStep,
    LanguageCoverage,
    ScanResult,
    SourceKind,
    StepKind,
)

COMMAND_DIR = Path(__file__).parent / "fixtures" / "rules" / "command"

needs_opengrep = pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")


def _have_node() -> bool:
    try:
        resolve_ts.find_node()
    except resolve_ts.ResolverError:
        return False
    return True


needs_node = pytest.mark.skipif(not _have_node(), reason="no Node runtime (set ROWAN2_NODE)")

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
def test_check_flow_rechecks_a_file_changed_since_the_scan(scanned):
    repo, _, _ = scanned
    path = repo / "safe_list_form.py"
    original = path.read_text(encoding="utf-8")
    path.write_text(original + "\n# edited\n", encoding="utf-8")
    try:
        answer = _call(mcp_server.check_flow, "safe_list_form.py", 1)
        assert "error" not in answer, answer
        assert answer["rechecked"] == ["safe_list_form.py"]
    finally:
        path.write_text(original, encoding="utf-8")
        _call(mcp_server.scan, str(repo))  # leave the shared scan as it was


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


class _FakeScan:
    """Stands in for rowan2.scan.scan: counts runs, runs the TypeScript resolver (so its
    dependencies are recorded as a real scan's are), and returns `coverage`."""

    def __init__(self, monkeypatch, coverage=None, resolve=False):
        self.runs = 0
        self.coverage = coverage or {}
        self.resolve = resolve
        monkeypatch.setattr(mcp_server, "run_scan", self)

    def __call__(self, root, ruleset, python=None, suppressed=None):
        self.runs += 1
        if self.resolve:
            resolve_ts.resolve_calls(root)
        return ScanResult(
            engine_version="test",
            rules_version="test",
            input_hash=f"{self.runs:064x}",
            coverage=self.coverage,
        )


def test_scan_refuses_an_interpreter_inside_the_repo(layout, monkeypatch):
    repo, _ = layout
    _FakeScan(monkeypatch)
    fake = repo / "python"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    assert "allowed root" in _call(mcp_server.scan, str(repo), str(fake))["error"]


def test_scan_refuses_an_interpreter_in_any_allowed_root_or_scanned_repo(tmp_path, monkeypatch):
    allowed, elsewhere = tmp_path / "allowed", tmp_path / "elsewhere"
    repo, sibling, cached = allowed / "repo", allowed / "sibling", elsewhere / "cached"
    for d in (repo, sibling / "bin", cached / "bin", elsewhere / "bin"):
        d.mkdir(parents=True)
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(allowed))
    fake = _FakeScan(monkeypatch)
    for python in (sibling / "bin" / "python", cached / "bin" / "python"):
        python.write_text("#!/bin/sh\n", encoding="utf-8")
    # A link from outside every root to a sibling repo's interpreter.
    (elsewhere / "bin" / "python").symlink_to(sibling / "bin" / "python")
    mcp_server._CACHE[cached.resolve()] = mcp_server._Cached(
        ScanResult(engine_version="t", rules_version="t", input_hash="0" * 64), {}, None, {}, {}
    )
    for python in (
        sibling / "bin" / "python",  # another repo under the allowed root
        cached / "bin" / "python",  # a repo scanned earlier
        elsewhere / "bin" / "python",
    ):
        answer = _call(mcp_server.scan, str(repo), str(python))
        assert "allowed root or a scanned repo" in answer["error"], python
    assert fake.runs == 0
    outside = tmp_path / "python"
    outside.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setenv("ROWAN_MCP_PYTHONS", str(outside))
    assert "error" not in _call(mcp_server.scan, str(repo), str(outside))
    assert fake.runs == 1


def test_scan_refuses_an_interpreter_the_operator_did_not_list(tmp_path, monkeypatch):
    """An agent that can write a file outside every root must not be able to run it."""
    repo, elsewhere = tmp_path / "repo", tmp_path / "elsewhere"
    repo.mkdir()
    elsewhere.mkdir()
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(repo))
    fake = _FakeScan(monkeypatch)
    planted = elsewhere / "python"
    planted.write_text("#!/bin/sh\n", encoding="utf-8")
    for listed in (None, str(elsewhere / "other-python")):
        if listed:
            monkeypatch.setenv("ROWAN_MCP_PYTHONS", listed)
        else:
            monkeypatch.delenv("ROWAN_MCP_PYTHONS", raising=False)
        answer = _call(mcp_server.scan, str(repo), str(planted))
        assert "ROWAN_MCP_PYTHONS" in answer["error"], listed
    assert fake.runs == 0
    monkeypatch.setenv("ROWAN_MCP_PYTHONS", f"{elsewhere / 'other-python'}{os.pathsep}{planted}")
    assert "error" not in _call(mcp_server.scan, str(repo), str(planted))
    assert fake.runs == 1


@needs_node
def test_scan_rescans_when_anything_the_scan_read_changes(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    shared = tmp_path / "shared.json"  # a config outside the repo, reached by extends
    shared.write_text("{}")
    (repo / "tsconfig.json").write_text('{"extends": "../shared.json"}')
    (repo / "app.js").write_text("function f() {}\n")
    (repo / "weights.pkl").write_bytes(b"(S'a'\n.")
    (repo / "pyproject.toml").write_text("")
    fake = _FakeScan(monkeypatch, resolve=True)
    _call(mcp_server.scan, str(repo))
    _call(mcp_server.scan, str(repo))
    assert fake.runs == 1
    edits = [
        (repo / "app.js", "function g() {}\n"),  # JavaScript source
        (repo / "weights.pkl", "(S'b'\n."),  # a model file
        (repo / "pyproject.toml", "[tool.x]\n"),  # the Python resolver's config
        (shared, '{"compilerOptions": {}}'),  # a TypeScript config outside the repo
    ]
    for runs, (path, text) in enumerate(edits, start=2):
        path.write_text(text)
        _call(mcp_server.scan, str(repo))
        assert fake.runs == runs, path.name
        _call(mcp_server.scan, str(repo))
        assert fake.runs == runs, path.name


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks")
def test_scan_rescans_when_a_go_replace_target_is_retargeted(tmp_path, monkeypatch):
    # Retargeting a symlink a replace names changes no .go file or go.mod, but changes
    # which package an import is.
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    repo = tmp_path / "repo"
    for d in ("safe", "vuln"):
        (repo / d).mkdir(parents=True)
        (repo / d / "d.go").write_text("package dep\n")
    (repo / "go.mod").write_text("module example.com/m\n\nreplace example.com/dep => ./link\n")
    (repo / "main.go").write_text("package main\n")
    (repo / "link").symlink_to("safe")
    fake = _FakeScan(monkeypatch)
    _call(mcp_server.scan, str(repo))
    _call(mcp_server.scan, str(repo))
    assert fake.runs == 1
    (repo / "link").unlink()
    (repo / "link").symlink_to("vuln")
    _call(mcp_server.scan, str(repo))
    assert fake.runs == 2


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks")
def test_scan_rescans_when_go_replace_links_swap_or_a_broken_one_is_fixed(tmp_path, monkeypatch):
    # The set of directories the replaces resolve to stays the same; which module
    # maps to which does not.
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    repo = tmp_path / "repo"
    for d in ("dir1", "dir2"):
        (repo / d).mkdir(parents=True)
        (repo / d / "d.go").write_text("package dep\n")
    (repo / "go.mod").write_text(
        "module example.com/m\n\nreplace example.com/a => ./link_a\n"
        "replace example.com/b => ./link_b\n"
    )
    (repo / "main.go").write_text("package main\n")
    (repo / "link_a").symlink_to("dir1")
    (repo / "link_b").symlink_to("dir2")
    fake = _FakeScan(monkeypatch)
    _call(mcp_server.scan, str(repo))
    for link, target in (("link_a", "dir2"), ("link_b", "dir1")):
        (repo / link).unlink()
        (repo / link).symlink_to(target)
    _call(mcp_server.scan, str(repo))
    assert fake.runs == 2
    (repo / "link_b").unlink()
    (repo / "link_b").symlink_to("nowhere")
    _call(mcp_server.scan, str(repo))
    assert fake.runs == 3
    (repo / "link_b").unlink()
    (repo / "link_b").symlink_to("dir1")
    _call(mcp_server.scan, str(repo))
    assert fake.runs == 4


def test_scan_rescans_when_a_go_module_file_changes(tmp_path, monkeypatch):
    # The Go resolver maps imports through every governing go.mod, nested ones too.
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    (repo / "main.go").write_text("package main\n")
    (repo / "tools" / "t.go").write_text("package t\n")
    names = ["go.mod", "go.sum", "go.work", "tools/go.mod"]
    for name in names:
        (repo / name).write_text("module example.com/m\n")
    fake = _FakeScan(monkeypatch)
    _call(mcp_server.scan, str(repo))
    for runs, name in enumerate(names, start=2):
        (repo / name).write_text(f"module example.com/m{runs}\n")
        _call(mcp_server.scan, str(repo))
        assert fake.runs == runs, name
        _call(mcp_server.scan, str(repo))
        assert fake.runs == runs, name


def test_check_flow_reads_the_file_s_own_language_coverage(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    (tmp_path / "app.js").write_text("exec(x);\n")
    (tmp_path / "bad.ts").write_text("exec(x);\n")
    (tmp_path / "app.go").write_text("package main\n")
    clean = LanguageCoverage(files_parsed=1, files_failed=0, calls_unresolved=0, bounds_hit=0)
    failed = LanguageCoverage(
        files_parsed=0, files_failed=1, calls_unresolved=0, bounds_hit=0, failed_files=["bad.ts"]
    )
    _FakeScan(monkeypatch, {"javascript": clean, "typescript": failed})
    _call(mcp_server.scan, str(tmp_path))
    full = {
        f: _call(mcp_server.check_flow, f, 1)["file_fully_analyzed"] for f in tmp_path.iterdir()
    }
    # app.go: its language has no coverage entry, so it was not analyzed
    assert {f.name: v for f, v in full.items()} == {
        "app.js": True,
        "bad.ts": False,
        "app.go": False,
    }
    (tmp_path / "app.js").write_text("exec(y);\n")
    answer = _call(mcp_server.check_flow, "app.js", 1)
    assert answer["rechecked"] == ["app.js"]


def test_check_flow_survives_a_file_nested_past_the_parser_s_limits(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    (tmp_path / "deep.py").write_text("x = " + " + ".join(["1"] * 100_000) + "\n")
    (tmp_path / "stack.py").write_text("x = " + "-" * 200_000 + "1\n")
    _FakeScan(monkeypatch)
    _call(mcp_server.scan, str(tmp_path))
    for name in ("deep.py", "stack.py"):
        answer = _call(mcp_server.check_flow, name, 1)
        assert answer["statement_lines"] == [1, 1], name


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
    hashes, languages = mcp_server._inputs(tmp_path.resolve())
    mcp_server._CACHE[tmp_path.resolve()] = mcp_server._Cached(result, hashes, None, languages, {})
    answer = _call(mcp_server.check_flow, "app.py", 2)
    assert answer["flow_found"] is False
    assert answer["flows"] == []
    assert answer["unproven"][0]["evidence_tier"] == "pattern-only"
    pattern_id = answer["unproven"][0]["id"]
    assert _call(mcp_server.explain, pattern_id)["proven"] is False
    assert _call(mcp_server.check_flow, "app.py", 3)["flow_found"] is True


def test_check_flow_with_no_flow_says_when_runs_timed_out(tmp_path, monkeypatch):
    # Issue #121: "no flow found" must not read as clean when a round was dropped.
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    (tmp_path / "app.py").write_text("import os\nos.system(x2)\n", encoding="utf-8")
    cov = LanguageCoverage(
        files_parsed=1, files_failed=0, calls_unresolved=0, bounds_hit=1, runs_timed_out=1
    )
    result = ScanResult(
        engine_version="test",
        rules_version="test",
        input_hash="0" * 64,
        coverage={"python": cov},
        findings=[],
    )
    hashes, languages = mcp_server._inputs(tmp_path.resolve())
    mcp_server._CACHE[tmp_path.resolve()] = mcp_server._Cached(result, hashes, None, languages, {})
    answer = _call(mcp_server.check_flow, "app.py", 2)
    assert answer["flow_found"] is False
    assert answer["repo_runs_timed_out"] == 1
    assert "1 cross-file runs hit the time limit" in answer["answer"]


@pytest.mark.skipif(importlib.util.find_spec("mcp") is None, reason="mcp extra not installed")
def test_tools_register_over_mcp():
    import asyncio

    tools = asyncio.run(mcp_server.build_server().list_tools())
    assert sorted(t.name for t in tools) == [
        "check_flow",
        "coverage",
        "explain",
        "recheck",
        "scan",
    ]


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


@needs_opengrep
def test_a_changed_javascript_file_is_never_served_from_the_old_scan(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    app = tmp_path / "app.js"
    app.write_text(
        'const { exec } = require("child_process");\n'
        'const express = require("express");\n'
        "const app = express();\n"
        'app.get("/x", (req, res) => {\n'
        "  exec(req.query.cmd);\n"
        "});\n"
    )
    first = _call(mcp_server.scan, str(tmp_path))
    answer = _call(mcp_server.check_flow, str(app), 5)
    assert (answer["flow_found"], answer["file_fully_analyzed"]) == (True, True)
    app.write_text(app.read_text().replace("exec(req.query.cmd);", "exec('ls');"))
    answer = _call(mcp_server.check_flow, str(app), 5)
    assert (answer["rechecked"], answer["flow_found"]) == (["app.js"], False)
    assert _call(mcp_server.scan, str(tmp_path))["input_hash"] != first["input_hash"]


@needs_opengrep
def test_scan_evicts_oldest_after_max_cached_scans(scanned):
    repo, _, _ = scanned
    line = _line_of(repo / "http_flask_os_system.py", "os.system")
    answer = _call(mcp_server.check_flow, str(repo / "http_flask_os_system.py"), line)
    assert answer["flow_found"]
    finding_id = answer["flows"][0]["id"]
    new_roots = []
    for i in range(mcp_server._MAX_CACHED_SCANS):
        new = repo.parent / f"evict-{i}"
        new.mkdir()
        shutil.copy(COMMAND_DIR / "safe_list_form.py", new / "safe_list_form.py")
        summary = _call(mcp_server.scan, str(new))
        assert "error" not in summary, summary
        new_roots.append(new.resolve())
    assert repo.resolve() not in mcp_server._CACHE
    assert set(new_roots) == set(mcp_server._CACHE)
    assert "no finding" in _call(mcp_server.explain, finding_id)["error"]


def test_rescan_refreshes_recency(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    repos = []
    for i in range(mcp_server._MAX_CACHED_SCANS):
        repo = tmp_path / f"repo-{i}"
        repo.mkdir()
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        states, languages = mcp_server._inputs(repo.resolve())
        result = ScanResult(
            engine_version="test",
            rules_version="test",
            input_hash="0" * 64,
            findings=[],
        )
        mcp_server._CACHE[repo.resolve()] = mcp_server._Cached(
            result, states, None, languages, resolve_ts.dependencies(repo.resolve())
        )
        repos.append(repo.resolve())
    # A cache-hit rescan of the oldest refreshes it to most recent.
    summary = _call(mcp_server.scan, str(repos[0]))
    assert "error" not in summary, summary
    new_repo = tmp_path / "repo-new"
    new_repo.mkdir()
    (new_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(
        mcp_server,
        "run_scan",
        lambda *args, **kwargs: ScanResult(
            engine_version="test", rules_version="test", input_hash="0" * 64, findings=[]
        ),
    )
    summary = _call(mcp_server.scan, str(new_repo))
    assert "error" not in summary, summary
    assert repos[0] in mcp_server._CACHE  # refreshed, so it survives
    assert repos[1] not in mcp_server._CACHE  # now the oldest, so it is dropped
    assert new_repo.resolve() in mcp_server._CACHE


def test_check_flow_and_explain_report_near_miss_guards(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    app = tmp_path / "app.py"
    app.write_text(
        "import os\n"
        'BLOCKED = ("ls",)\n'
        "def run(x3):\n"
        "    if x3 in BLOCKED:\n"
        "        return\n"
        "    os.system(x3)\n",
        encoding="utf-8",
    )
    finding = Finding(
        rule="py-command-injection",
        cwe="CWE-78",
        base_severity="high",
        evidence_tier=EvidenceTier.taint_flow,
        source_kind=SourceKind.http_input,
        flow=[
            FlowStep(file="app.py", line=3, snippet="x3", kind=StepKind.source),
            FlowStep(file="app.py", line=6, snippet="os.system(x3)", kind=StepKind.sink),
        ],
        message="shell command from input",
    )
    result = ScanResult(
        engine_version="test",
        rules_version="test",
        input_hash="0" * 64,
        findings=[finding],
    )
    hashes, languages = mcp_server._inputs(tmp_path.resolve())
    mcp_server._CACHE[tmp_path.resolve()] = mcp_server._Cached(result, hashes, None, languages, {})
    answer = _call(mcp_server.check_flow, "app.py", 6)
    assert answer["flow_found"] is True
    assert len(answer["near_miss_guards"]) == 1
    assert answer["near_miss_guards"][0]["line"] == 4
    assert answer["near_miss_guards"][0]["kind"] == "blocklist-membership"
    explained = _call(mcp_server.explain, finding.id)
    assert explained["near_miss_guards"] == answer["near_miss_guards"]


@needs_opengrep
@needs_node
def test_check_flow_and_explain_show_a_typescript_near_miss_on_the_flow(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    app = repo / "app.ts"
    app.write_text(
        'import express from "express";\n'
        "const app = express();\n"
        'app.get("/proxy", async (req, res) => {\n'
        "  const url = String(req.query.url);\n"
        '  if (new URL(url).protocol !== "https:") return res.sendStatus(400);\n'
        "  const upstream = await fetch(url);\n"
        "  res.send(await upstream.text());\n"
        "});\n",
        encoding="utf-8",
    )
    _call(mcp_server.scan, str(repo))
    answer = _call(mcp_server.check_flow, str(app), 6)
    assert answer["flow_found"] is True
    (flow,) = answer["flows"]
    notes = [s["note"] for s in flow["flow"] if (s["note"] or "").startswith("near-miss guard")]
    assert len(notes) == 1 and notes[0].startswith("near-miss guard (url-scheme-only): ")
    assert [m["kind"] for m in answer["near_miss_guards"]] == ["url-scheme-only"]
    explained = _call(mcp_server.explain, flow["id"])
    assert explained["finding"]["flow"] == flow["flow"]


@needs_opengrep
def test_recheck_verifies_edited_file_and_reports_rechecked_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    vuln = repo / "http_flask_os_system.py"
    safe = repo / "safe_list_form.py"
    shutil.copy(COMMAND_DIR / "http_flask_os_system.py", vuln)
    shutil.copy(COMMAND_DIR / "safe_list_form.py", safe)
    _call(mcp_server.scan, str(repo))
    sink_line = _line_of(vuln, "os.system")
    assert _call(mcp_server.check_flow, str(vuln), sink_line)["flow_found"] is True

    # Edit vuln to add an allowlist guard before os.system("ping -c 1 " + host)
    text = vuln.read_text(encoding="utf-8")
    guarded_text = text.replace(
        '    os.system("ping -c 1 " + host)',
        '    if host not in ("127.0.0.1", "localhost"):\n        return "denied"\n    os.system("ping -c 1 " + host)',
    )
    vuln.write_text(guarded_text, encoding="utf-8")
    new_sink_line = _line_of(vuln, "os.system")

    rechecked = _call(mcp_server.recheck, str(vuln), new_sink_line)
    assert "error" not in rechecked, rechecked
    assert rechecked["rechecked"] == ["http_flask_os_system.py"]
    assert rechecked["flow_found"] is False

    # Calling recheck again with no further edits does not re-run the scan
    noop = _call(mcp_server.recheck, str(vuln))
    assert noop["rechecked"] == []


@needs_opengrep
def test_recheck_brings_back_a_finding_when_its_guard_is_removed(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    vuln = repo / "http_flask_os_system.py"
    text = (COMMAND_DIR / "http_flask_os_system.py").read_text(encoding="utf-8")
    sink = '    os.system("ping -c 1 " + host)'
    guard = '    if host not in ("127.0.0.1", "localhost"):\n        return "denied"\n'
    vuln.write_text(text.replace(sink, guard + sink), encoding="utf-8")

    # The dependency scan's own guard check runs after the scan's main one (SCA
    # dep-taint flows); what it suppresses must not replace what the scan suppressed.
    scan_deps = deps.scan_deps

    def later_guard_check(target, *args, **kwargs):
        guards.filter_guarded(target, [])
        return scan_deps(target, *args, **kwargs)

    monkeypatch.setattr(deps, "scan_deps", later_guard_check)
    _call(mcp_server.scan, str(repo))
    assert (
        _call(mcp_server.check_flow, str(vuln), _line_of(vuln, "os.system"))["flow_found"] is False
    )

    # Removing the guard is a guard-only edit, so the answer comes from the fast path.
    monkeypatch.setattr(mcp_server, "run_scan", lambda *a, **k: pytest.fail("full rescan"))
    vuln.write_text(text, encoding="utf-8")
    rechecked = _call(mcp_server.recheck, str(vuln), _line_of(vuln, "os.system"))
    assert "error" not in rechecked, rechecked
    assert rechecked["flow_found"] is True


def _guarded_repo(tmp_path, monkeypatch, guard: str) -> Path:
    """A scanned repo whose one handler then gains `guard` above its os.system call."""
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    vuln = repo / "http_flask_os_system.py"
    shutil.copy(COMMAND_DIR / "http_flask_os_system.py", vuln)
    _call(mcp_server.scan, str(repo))
    sink = '    os.system("ping -c 1 " + host)'
    vuln.write_text(vuln.read_text(encoding="utf-8").replace(sink, guard + sink), encoding="utf-8")
    return vuln


ALLOWLIST = '    if host not in ("127.0.0.1", "localhost"):\n        return "denied"\n'


@needs_opengrep
def test_check_flow_after_a_guard_edit_answers_from_the_fast_path(tmp_path, monkeypatch):
    vuln = _guarded_repo(tmp_path, monkeypatch, ALLOWLIST)
    monkeypatch.setattr(mcp_server, "run_scan", lambda *a, **k: pytest.fail("full rescan"))
    started = time.perf_counter()
    answer = _call(mcp_server.check_flow, str(vuln), _line_of(vuln, "os.system"))
    elapsed = time.perf_counter() - started
    assert (answer["rechecked"], answer["flow_found"]) == (["http_flask_os_system.py"], False)
    assert elapsed < 0.2, elapsed  # #66's target for a re-check without a rescan


@needs_opengrep
def test_check_flow_after_an_ineffective_guard_keeps_the_flow_at_its_new_line(
    tmp_path, monkeypatch
):
    blocklist = '    if host == "evil.example":\n        return "denied"\n'
    vuln = _guarded_repo(tmp_path, monkeypatch, blocklist)
    monkeypatch.setattr(mcp_server, "run_scan", lambda *a, **k: pytest.fail("full rescan"))
    line = _line_of(vuln, "os.system")
    answer = _call(mcp_server.check_flow, str(vuln), line)
    assert answer["flow_found"] is True
    assert answer["flows"][0]["flow"][-1]["line"] == line


@needs_opengrep
def test_check_flow_after_a_config_edit_rescans_in_full(tmp_path, monkeypatch):
    vuln = _guarded_repo(tmp_path, monkeypatch, ALLOWLIST)
    (vuln.parent / "pyproject.toml").write_text("[tool.x]\n", encoding="utf-8")
    rescans = []
    real = mcp_server.run_scan
    monkeypatch.setattr(mcp_server, "run_scan", lambda *a, **k: rescans.append(1) or real(*a, **k))
    answer = _call(mcp_server.check_flow, str(vuln), _line_of(vuln, "os.system"))
    assert rescans == [1]
    assert answer["flow_found"] is False


@needs_opengrep
@needs_node
def test_recheck_of_a_guard_on_a_typescript_clients_python_tool(tmp_path, monkeypatch):
    # The store finding's write is in TypeScript; a guard-only edit to the Python tool
    # still comes from the fast path, both ways.
    monkeypatch.setenv("ROWAN_MCP_ROOTS", str(tmp_path))
    server = (
        "import os\nfrom mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP('demo')\n\n"
        "@mcp.tool()\ndef exec_cmd(cmd: str) -> str:\n    os.system(cmd)\n    return 'ok'\n"
    )
    client = (
        'import express from "express";\n\nconst app = express();\n\n'
        'app.post("/go", async (req, res) => {\n  const cmd = req.body.cmd;\n'
        '  await client.callTool({ name: "exec_cmd", arguments: { cmd } });\n'
        '  res.send("ok");\n});\n'
    )
    repo = tmp_path / "repo"
    for rel, text in {"app/__init__.py": "", "app/server.py": server, "web/c.ts": client}.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
    tool = repo / "app/server.py"
    _call(mcp_server.scan, str(repo))
    assert _call(mcp_server.check_flow, str(tool), _line_of(tool, "os.system"))["flow_found"]

    monkeypatch.setattr(mcp_server, "run_scan", lambda *a, **k: pytest.fail("full rescan"))
    guard = "    if cmd not in ('ls', 'pwd'):\n        return 'no'\n"
    tool.write_text(server.replace("    os.system", guard + "    os.system"), encoding="utf-8")
    answer = _call(mcp_server.recheck, str(tool), _line_of(tool, "os.system"))
    assert answer["flow_found"] is False
    tool.write_text(server, encoding="utf-8")
    assert _call(mcp_server.recheck, str(tool), _line_of(tool, "os.system"))["flow_found"]
