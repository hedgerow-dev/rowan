"""Tests for scripts/check_precision_gate.py."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_precision_gate.py"


def _write_json(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _gate(adjudicated: list[str] | None = None) -> dict:
    return {
        "repos": {
            "demo": {
                "git_url": "https://example.com/demo.git",
                "revision": "8330dfe",
                "adjudicated_high": adjudicated or [],
            }
        }
    }


def _report(
    findings: list[dict] | None = None,
    bounds_hit: int = 0,
    runs_timed_out: int = 0,
) -> dict:
    return {
        "engine_version": "0.1.0",
        "rules_version": "0.1.0",
        "input_hash": "0" * 64,
        "coverage": {
            "python": {
                "files_parsed": 10,
                "files_failed": 0,
                "calls_unresolved": 0,
                "bounds_hit": bounds_hit,
                "runs_timed_out": runs_timed_out,
            }
        },
        "findings": findings or [],
    }


def _run(
    report_path: Path, repo_key: str, gate_path: Path, *extra: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(report_path), repo_key, "--gate", str(gate_path), *extra],
        capture_output=True,
        text=True,
        check=False,
    )


def _high_finding(fid: str = "abcd1234abcd1234", severity: str = "high") -> dict:
    return {
        "id": fid,
        "rule": "py-command-injection.http_input",
        "severity": severity,
        "flow": [
            {"file": "app.py", "line": 1, "snippet": "request.args", "kind": "source"},
            {"file": "app.py", "line": 5, "snippet": "os.system(x)", "kind": "sink"},
        ],
    }


def test_clean_pass_with_matching_full_revision(tmp_path: Path) -> None:
    gate = _write_json(tmp_path / "gate.json", _gate())
    medium = _high_finding(severity="medium")
    report = _write_json(tmp_path / "report.json", _report([medium]))
    proc = _run(report, "demo", gate, "--revision", "8330dfe1234567890")
    assert proc.returncode == 0
    assert "PASSED" in proc.stdout


def test_fails_on_wrong_revision(tmp_path: Path) -> None:
    gate = _write_json(tmp_path / "gate.json", _gate())
    report = _write_json(tmp_path / "report.json", _report())
    proc = _run(report, "demo", gate, "--revision", "deadbeef")
    assert proc.returncode == 1
    assert "revision mismatch" in proc.stderr


def test_fails_on_bounds_hit_or_timeout(tmp_path: Path) -> None:
    gate = _write_json(tmp_path / "gate.json", _gate())
    r_bounds = _write_json(tmp_path / "bounds.json", _report(bounds_hit=2))
    proc_bounds = _run(r_bounds, "demo", gate)
    assert proc_bounds.returncode == 1
    assert "bounds_hit=2" in proc_bounds.stderr

    r_timeout = _write_json(tmp_path / "timeout.json", _report(runs_timed_out=1))
    proc_timeout = _run(r_timeout, "demo", gate)
    assert proc_timeout.returncode == 1
    assert "runs_timed_out=1" in proc_timeout.stderr


def test_fails_on_unadjudicated_high_and_critical(tmp_path: Path) -> None:
    gate = _write_json(tmp_path / "gate.json", _gate())
    report = _write_json(
        tmp_path / "report.json",
        _report(
            [
                _high_finding("aaaa1111aaaa1111", "high"),
                _high_finding("bbbb2222bbbb2222", "critical"),
            ]
        ),
    )
    proc = _run(report, "demo", gate)
    assert proc.returncode == 1
    assert "aaaa1111aaaa1111" in proc.stderr
    assert "bbbb2222bbbb2222" in proc.stderr
    assert "py-command-injection.http_input:app.py:5" in proc.stderr


def test_passes_when_adjudicated_by_id_or_rule_path_line(tmp_path: Path) -> None:
    gate_id = _write_json(tmp_path / "gate_id.json", _gate(["aaaa1111aaaa1111"]))
    report = _write_json(tmp_path / "report.json", _report([_high_finding("aaaa1111aaaa1111")]))
    assert _run(report, "demo", gate_id).returncode == 0

    gate_loc = _write_json(
        tmp_path / "gate_loc.json",
        _gate(["py-command-injection.http_input:app.py:5"]),
    )
    assert _run(report, "demo", gate_loc).returncode == 0

    gate_fp = _write_json(tmp_path / "gate_fp.json", _gate(["fp-999"]))
    fp_report = _write_json(
        tmp_path / "fp_report.json",
        _report(
            [
                {
                    "fingerprint": "fp-999",
                    "rule_id": "r1",
                    "severity": "high",
                    "path": "a.py",
                    "line": 3,
                }
            ]
        ),
    )
    assert _run(fp_report, "demo", gate_fp).returncode == 0


def test_exit_2_on_unknown_repo_or_missing_file(tmp_path: Path) -> None:
    gate = _write_json(tmp_path / "gate.json", _gate())
    report = _write_json(tmp_path / "report.json", _report())
    assert _run(report, "missing-repo", gate).returncode == 2
    assert _run(tmp_path / "nope.json", "demo", gate).returncode == 2
    assert _run(report, "demo", tmp_path / "nope_gate.json").returncode == 2
