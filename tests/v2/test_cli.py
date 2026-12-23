"""Tests for the v2 command line (rowan2.cli)."""

import json
import platform
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from rowan2 import crossfile, opengrep
from rowan2.cli import main
from rowan2.resolve_py import LangserverError, find_langserver

COMMAND_DIR = Path(__file__).parent / "fixtures" / "rules" / "command"
VULNERABLE = COMMAND_DIR / "http_flask_os_system.py"
SAFE = COMMAND_DIR / "safe_constant_command.py"

needs_opengrep = pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")


def _have_langserver() -> bool:
    try:
        find_langserver()
    except LangserverError:
        return False
    return True


needs_langserver = pytest.mark.skipif(
    not _have_langserver(), reason="no basedpyright-langserver (set ROWAN2_PYRIGHT)"
)


def _run(*args: str):
    return CliRunner().invoke(main, list(args))


@needs_opengrep
def test_json_is_byte_identical_across_runs():
    first = _run("scan", str(COMMAND_DIR), "-f", "json")
    second = _run("scan", str(COMMAND_DIR), "-f", "json")
    assert first.exit_code == 0, first.stderr
    assert first.stdout_bytes == second.stdout_bytes
    assert json.loads(first.stdout)["findings"]


@needs_opengrep
def test_sarif_is_valid_json_version_2_1_0(tmp_path):
    out = tmp_path / "out.sarif"
    result = _run("scan", str(VULNERABLE), "-f", "sarif", "-o", str(out))
    assert result.exit_code == 0, result.stderr
    assert result.stdout == ""
    text = out.read_text(encoding="utf-8")
    assert text.endswith("}\n")
    assert json.loads(text)["version"] == "2.1.0"


@needs_opengrep
def test_fail_on_high_exits_1_on_vulnerable_and_0_on_safe():
    assert _run("scan", str(VULNERABLE), "--fail-on", "high").exit_code == 1
    assert _run("scan", str(SAFE), "--fail-on", "high").exit_code == 0


@needs_opengrep
def test_text_on_safe_file_reports_coverage_and_no_findings():
    result = _run("scan", str(SAFE), "-f", "text")
    assert result.exit_code == 0, result.stderr
    assert "Coverage" in result.stdout
    assert "Not analyzed" in result.stdout
    assert "calls not followed across files" in result.stdout
    assert result.stdout.rstrip().endswith(
        "No problems found. That is not proof the code is safe: see Coverage."
    )
    assert "  go:" not in result.stdout  # a language with no files is not listed


@needs_opengrep
def test_text_lists_one_line_per_finding():
    result = _run("scan", str(VULNERABLE), "-f", "text")
    assert result.exit_code == 0, result.stderr
    assert "http_flask_os_system.py:" in result.stdout
    assert "from web request input" in result.stdout
    assert "Pass arguments as a list" in result.stdout  # the fix, not only the rule id
    assert "No problems found" not in result.stdout
    assert result.stdout.rstrip().endswith("(2 critical). Each is a lead to check.")


@needs_opengrep
def test_text_says_why_example_code_is_rated_low(tmp_path):
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "app.py").write_text(VULNERABLE.read_text(encoding="utf-8"))
    result = _run("scan", str(tmp_path), "-f", "text", "--fail-on", "high")
    assert result.exit_code == 0, result.stderr  # nothing above low, so no failure
    assert "LOW       examples/app.py:" in result.stdout
    assert "only test, example, script or docs code" in result.stdout


def test_missing_path_exits_2(tmp_path):
    assert _run("scan", str(tmp_path / "nope")).exit_code == 2


def test_jobs_below_1_exits_2():
    result = _run("scan", str(SAFE), "--jobs", "0")
    assert result.exit_code == 2
    assert "Invalid value" in result.output


def test_set_parallel_runs_rejects_below_1_and_restores():
    old = crossfile.PARALLEL_RUNS
    try:
        with pytest.raises(ValueError):
            crossfile.set_parallel_runs(0)
        crossfile.set_parallel_runs(2)
        assert crossfile.PARALLEL_RUNS == 2
        assert crossfile._SLOTS._value == 2
    finally:
        crossfile.set_parallel_runs(old)


@needs_opengrep
def test_jobs_option_reaches_crossfile_and_opengrep(monkeypatch):
    # Opengrep's own default is every core: each run must get its share (issue #29).
    jobs = []
    real = opengrep._run_once

    def spy(binary, rules_file, root, files, timeout, n):
        jobs.append(n)
        return real(binary, rules_file, root, files, timeout, n)

    monkeypatch.setattr(opengrep, "_run_once", spy)
    old = crossfile.PARALLEL_RUNS
    try:
        result = _run("scan", str(SAFE), "--jobs", "2", "--no-cache")
        assert result.exit_code == 0, result.stderr
        assert crossfile.PARALLEL_RUNS == 2
        assert crossfile._SLOTS._value == 2
    finally:
        crossfile.set_parallel_runs(old)
    assert 2 in jobs  # the in-file scan, one run at a time
    assert set(jobs) <= {1, 2}  # cross-file runs, up to 2 side by side, 1 core each


def test_engine_failure_exits_2_with_one_line_error(monkeypatch):
    monkeypatch.setattr(
        opengrep,
        "locate_opengrep",
        lambda: (None, "no compatible Opengrep 2.x binary found; run `rowan install-engine`"),
    )
    result = _run("scan", str(SAFE))
    assert result.exit_code == 2
    assert result.stdout == ""
    assert len(result.stderr.strip().splitlines()) == 1


def test_self_test_fails_without_opengrep(monkeypatch):
    monkeypatch.setattr(
        opengrep,
        "locate_opengrep",
        lambda: (None, "no compatible Opengrep 2.x binary found; run `rowan install-engine`"),
    )
    result = _run("self-test")
    assert result.exit_code == 1
    assert "[OK] rules load" in result.stdout
    assert "[FAIL]" in result.stdout


@needs_opengrep
def test_self_test_passes():
    result = _run("self-test")
    assert result.exit_code == 0, result.stdout
    assert "[FAIL]" not in result.stdout


@needs_opengrep
@needs_langserver
def test_engine_version_names_the_resolver_and_its_interpreter():
    with_python = _run("scan", str(COMMAND_DIR), "-f", "json", "--python", sys.executable)
    without = _run("scan", str(COMMAND_DIR), "-f", "json")
    assert with_python.exit_code == 0, with_python.stderr
    version = json.loads(with_python.stdout)["engine_version"]
    assert "; basedpyright " in version
    assert f"; python Python {platform.python_version()};" in version
    assert "; python none;" in json.loads(without.stdout)["engine_version"]


def test_install_engine_uses_default_prefix_for_pinned_version(tmp_path, monkeypatch):
    # The command self-test and every "Opengrep not found" message point users to.
    from rowan2 import install_opengrep

    calls = []
    monkeypatch.setattr(install_opengrep, "install", lambda *a, **k: calls.append((a, k)))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    result = CliRunner().invoke(main, ["install-engine"])
    assert result.exit_code == 0, result.output
    assert calls == [((None,), {"require_signature": True, "version": None})]


def test_install_engine_failure_is_one_line_and_exit_2(monkeypatch):
    from rowan2 import install_opengrep

    def refuse(*a, **k):
        raise RuntimeError("cosign is not on PATH\nrefusing an unverified binary")

    monkeypatch.setattr(install_opengrep, "install", refuse)
    result = CliRunner().invoke(main, ["install-engine", "--version", "latest"])
    assert result.exit_code == 2
    assert result.output.strip() == (
        "rowan: error: cosign is not on PATH refusing an unverified binary"
    )


@needs_opengrep
def test_unmodelled_packages_in_text_and_sarif(tmp_path):
    (tmp_path / "app.py").write_text("import sanic\nimport fastapi\n")
    (tmp_path / "worker.py").write_text("from sanic import Sanic\n")
    text = _run("scan", str(tmp_path), "-f", "text")
    assert text.exit_code == 0, text.stderr
    assert "    unmodelled packages: sanic (2 files)\n" in text.stdout
    sarif = _run("scan", str(tmp_path), "-f", "sarif")
    coverage = json.loads(sarif.stdout)["runs"][0]["properties"]["coverage"]
    assert coverage["python"]["unmodelled_packages"] == {"sanic": 2}


@needs_opengrep
def test_exclude_leaves_paths_out_of_the_scan(tmp_path):
    (tmp_path / "tests").mkdir()
    for rel in ("app.py", "tests/app.py"):
        (tmp_path / rel).write_text(VULNERABLE.read_text(encoding="utf-8"), encoding="utf-8")
    result = _run("scan", str(tmp_path), "-f", "json", "--exclude", "tests")
    assert result.exit_code == 0, result.stderr
    doc = json.loads(result.stdout)
    assert {f["flow"][-1]["file"] for f in doc["findings"]} == {"app.py"}
    assert doc["coverage"]["python"]["files_parsed"] == 1
    text = _run("scan", str(tmp_path), "--exclude", "tests")
    assert "Excluded by --exclude: tests" in text.stdout


def _coverage_only(monkeypatch, parsed, failed, timed_out=0):
    from rowan2 import cli
    from rowan2.schema import LanguageCoverage, ScanResult, hash_inputs

    files = [f"f{i}.py" for i in range(failed)]
    cov = LanguageCoverage(
        files_parsed=parsed,
        files_failed=failed,
        calls_unresolved=0,
        bounds_hit=failed + timed_out,
        failed_files=files,
        runs_timed_out=timed_out,
    )
    deps = LanguageCoverage(files_parsed=0, files_failed=1, calls_unresolved=0, bounds_hit=0)
    result = ScanResult(
        engine_version="t",
        rules_version="r",
        input_hash=hash_inputs([]),
        coverage={"python": cov, "dependencies": deps},
        findings=[],
    )
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: result)


def test_scan_where_no_file_was_analyzed_exits_2(tmp_path, monkeypatch):
    # Issue #92: under load every file hit the time bound, and the scan looked clean.
    _coverage_only(monkeypatch, parsed=0, failed=3)
    out = tmp_path / "report.json"
    result = _run("scan", str(tmp_path), "-f", "json", "-o", str(out))
    assert result.exit_code == 2
    assert "no file was analyzed" in result.stderr
    assert json.loads(out.read_text())["coverage"]["python"]["files_failed"] == 3


def test_scan_with_a_timed_out_run_warns_and_exits_0(tmp_path, monkeypatch):
    # Issue #121: a timed-out cross-file run drops findings; the report must say so.
    _coverage_only(monkeypatch, parsed=3, failed=0, timed_out=2)
    out = tmp_path / "report.json"
    result = _run("scan", str(tmp_path), "-f", "json", "-o", str(out))
    assert result.exit_code == 0, result.stderr
    assert "2 cross-file runs hit the time limit" in result.stderr
    assert json.loads(out.read_text())["coverage"]["python"]["runs_timed_out"] == 2
    text = _run("scan", str(tmp_path))
    assert "2 cross-file runs timed out" in text.stdout


def test_scan_with_some_files_analyzed_still_exits_0(tmp_path, monkeypatch):
    _coverage_only(monkeypatch, parsed=1, failed=3)
    result = _run("scan", str(tmp_path))
    assert result.exit_code == 0, result.stderr


def test_scan_that_crashes_exits_2_not_1(tmp_path, monkeypatch):
    # Issue #107: an unexpected error exited 1, which CI reads as a --fail-on match.
    from rowan2 import cli

    def boom(*a, **k):
        raise AttributeError("'While' object has no attribute 'iter'")

    monkeypatch.setattr(cli, "run_scan", boom)
    result = _run("scan", str(tmp_path))
    assert result.exit_code == 2
    assert "rowan: error: internal error" in result.stderr
    assert "AttributeError" in result.stderr


def test_authz_is_on_by_default_and_no_authz_turns_it_off(tmp_path, monkeypatch):
    # Issue #99: missing-auth CVEs went unreported because the check was opt-in.
    from rowan2 import cli

    _coverage_only(monkeypatch, parsed=1, failed=0)
    stub = cli.run_scan
    seen = []
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: seen.append(k["authz"]) or stub())
    for args in ([], ["--authz"], ["--no-authz"]):
        assert _run("scan", str(tmp_path), *args).exit_code == 0
    assert seen == [True, True, False]


def test_timeout_option_reaches_the_scan(tmp_path, monkeypatch):
    # The 600 s default is too short for a large repo on a small machine.
    from rowan2 import cli

    _coverage_only(monkeypatch, parsed=1, failed=0)
    stub = cli.run_scan
    seen = []
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: seen.append(k["timeout"]) or stub())
    for args in ([], ["--timeout", "2400"]):
        assert _run("scan", str(tmp_path), *args).exit_code == 0
    assert seen == [600, 2400]
    assert _run("scan", str(tmp_path), "--timeout", "0").exit_code == 2


def test_no_crossfile_and_file_timeout_options(tmp_path, monkeypatch):
    from rowan2 import opengrep

    try:
        assert _run("scan", str(tmp_path), "--file-timeout", "-1").exit_code == 2
        if opengrep.find_opengrep() is None:
            pytest.skip("Opengrep not found")
        (tmp_path / "app.py").write_text(
            "import subprocess\nfrom flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "@app.get('/run')\n"
            "def run():\n"
            "    subprocess.run(request.args['cmd'], shell=True)\n",
            encoding="utf-8",
        )
        res = _run("scan", str(tmp_path), "--no-crossfile", "--file-timeout", "15", "--no-cache")
        assert res.exit_code == 0, res.output
        assert "Cross-file analysis disabled (--no-crossfile)" in res.output
        assert opengrep._FILE_TIMEOUT == 15
    finally:
        opengrep.set_file_timeout(0)
