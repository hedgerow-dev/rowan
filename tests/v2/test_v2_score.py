"""Synthetic checks of scripts/v2_score.py matching and summary logic."""

import importlib.util
import sys
from pathlib import Path

_PATH = Path(__file__).resolve().parents[2] / "scripts" / "v2_score.py"
_spec = importlib.util.spec_from_file_location("v2_score", _PATH)
v2_score = importlib.util.module_from_spec(_spec)
sys.modules["v2_score"] = v2_score  # dataclasses resolve annotations through it
_spec.loader.exec_module(v2_score)


def _finding(cwe: int, file_path: str = "/x/app.py", line: int = 5, severity: str = "high"):
    return v2_score.V2Finding(
        file_path=file_path,
        start_line=line,
        rule_id=f"py-x.{cwe}",
        cwe=cwe,
        severity=v2_score._Named(severity),
        message="m",
    )


def test_v2_finding_stands_in_only_for_its_own_class():
    f = _finding(78)
    assert v2_score.entry_rule_ids(f, ["AGENT-TOOL-001"], "CWE-77") == {"AGENT-TOOL-001"}
    assert v2_score.entry_rule_ids(f, ["AGENT-TOOL-001"], 22) == {"py-x.78"}
    assert v2_score.entry_rule_ids(f, ["CF-SINK-001"], None) == {"CF-SINK-001"}
    assert v2_score.cwe_class(1336) is None


def test_v1_vuln_case_grader_credits_v2_by_cwe_class():
    manifest = {
        "cases": [
            {"file": "python/eval.py", "cwe": 95, "expected_category": "injection"},
            {"file": "python/ssti.py", "cwe": 1336, "expected_category": "ssti"},
        ]
    }
    findings = [_finding(94, "/c/python/eval.py"), _finding(94, "/c/python/ssti.py")]
    results = v2_score.v1bench._score_vuln_cases(findings, manifest)
    assert [(r.found, r.match_mode) for r in results] == [(True, "cwe_class"), (False, "none")]


def test_ai_app_window_applies_to_v2_stand_ins():
    f = _finding(89, "/app/app/graph.py", line=25)
    index = [(f.file_path, f.start_line, r) for r in v2_score.entry_rule_ids(f, ["X-1"], 89)]
    assert v2_score.v1bench._ai_app_hit(index, "app/graph.py", 23, ["X-1"])
    assert not v2_score.v1bench._ai_app_hit(index, "app/graph.py", 40, ["X-1"])


def test_merge_summarizes_and_tags_misses():
    v1_rows = [
        {"id": "a", "role": "positive", "cwe": 78, "found": True},
        {"id": "b", "role": "positive", "cwe": 1336, "found": True},
        {"id": "c", "role": "positive", "cwe": 89, "found": False},
        {"id": "n", "role": "negative", "cwe": None, "found": False, "any": 0, "high": 0},
    ]
    v2_rows = [
        {"id": "a", "role": "positive", "cwe": 78, "found": True},
        {"id": "b", "role": "positive", "cwe": 1336, "found": False},
        {"id": "c", "role": "positive", "cwe": 89, "found": True},
        {"id": "n", "role": "negative", "cwe": None, "found": True, "any": 2, "high": 1},
    ]
    doc = v2_score.merge("vuln_cases", v1_rows, v2_rows)
    s = doc["summary"]
    assert (s["entries"], s["v1_hits"], s["v2_hits"]) == (3, 2, 2)
    assert (s["v2_negative_findings"], s["v2_high_fps"], s["v1_found_v2_missed"]) == (2, 1, 1)
    reasons = {e["id"]: e.get("miss_reason") for e in doc["entries"]}
    assert reasons == {"a": None, "b": v2_score.NOT_IN_SCOPE, "c": None, "n": None}
    cross = v2_score.merge("cross_file", v1_rows, v2_rows)["entries"]
    assert [e["miss_reason"] for e in cross if "miss_reason" in e] == [v2_score.CROSS_FILE]


def test_cross_file_stand_in_needs_a_multi_file_flow_through_the_caller():
    in_file = v2_score.V2Finding(
        "/c/a.py",
        12,
        "r",
        22,
        v2_score._Named("high"),
        "m",
        flow=(("/c/a.py", 11), ("/c/a.py", 12)),
    )
    spanning = v2_score.V2Finding(
        "/c/b.py", 5, "r", 78, v2_score._Named("high"), "m", flow=(("/c/a.py", 7), ("/c/b.py", 5))
    )
    assert not v2_score.is_cross_file(in_file)
    assert v2_score.is_cross_file(spanning)
    assert ("/c/a.py", 7) in v2_score.locations(spanning)
