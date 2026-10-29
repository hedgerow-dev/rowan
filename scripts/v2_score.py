#!/usr/bin/env python3
"""Score Rowan v2 (rowan2) against v1 on v1's Python benchmark corpora, plus
the TypeScript ts_agent_cases pairs and the JavaScript vuln_cases entries.

This decides the M1 gate: Python recall at least v1, and 0 High+ false
positives on clean code. Both engines are scored per entry, through the same
code, using the manifest loaders and hit predicates from scripts/benchmark.py.

One substitution is unavoidable. Most v1 corpora credit a finding by exact
v1 rule id (TNT-LLMOUT-001, AGENT-TOOL-001, CF-SINK-001, ...), and v2 rule ids
never equal those. So a v2 finding stands in for an entry's expected rule ids
when its CWE class equals the entry's declared CWE class (or for any class
when the corpus declares no CWE, as cross_file and second_order negatives do).
File, basename, line-window and symbol-scope rules are v1's, unchanged.

v1 is scored by scanning only the Python entry directories in-process with
benchmark.py's own `_scan_dir_retrying` (the exact config its benchmark uses),
because benchmark/baseline.json holds aggregates that cannot be split per entry.

Usage (v1 is rowan-sast 0.4.2 from PyPI, in a throwaway uv env, since this
project is also rowan-sast; v2 is this checkout's .venv/bin/rowan):
    uv sync && uv run --no-project --with rowan-sast==0.4.2 python scripts/v2_score.py \
        [--corpus NAME ...] [--clean-code-root DIR]

Writes benchmark/results/v2/<corpus>.json and prints a summary table.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import benchmark as v1bench

PROJECT_ROOT = v1bench.PROJECT_ROOT
GT = v1bench.GROUND_TRUTH
RESULTS_DIR = PROJECT_ROOT / "benchmark" / "results" / "v2"

# v2's six classes, keyed by the CWE each v2 class declares, with the sibling
# CWEs v1's corpora use for the same class (77 vs 78, 95 vs 94, 73 vs 22).
V2_CLASS_CWES: dict[int, frozenset[int]] = {
    78: frozenset({77, 78}),
    89: frozenset({89}),
    22: frozenset({22, 73}),
    918: frozenset({918}),
    94: frozenset({94, 95}),
    502: frozenset({502}),
    1336: frozenset({1336}),
    611: frozenset({611, 776}),
    943: frozenset({943}),
    601: frozenset({601}),
    1321: frozenset({1321}),
    79: frozenset({79}),
}

CROSS_FILE = "cross-file (expected until the layer lands)"
NOT_IN_SCOPE = "class not in v2 scope"
MISSING = "missing source or sink"

# Findings from reading the cases, attached to their entries as "note".
ENTRY_NOTES: dict[str, str] = {
    "cross_file:neg_builtin_call_same_named_method": (
        "v2's High finding is open(request.args.get('q')) at a.py:12, a real in-file path "
        "traversal in the fixture. The case is negative only for the cross-file edge."
    ),
    "py_agent_cases:xf_py_tool": (
        "Also cross-file (sink in xf_py_helpers.py); the cross-file layer alone does not "
        "close it because v2 has no FastMCP tool-parameter source."
    ),
    "py_agent_cases:xf_py_http_tool": (
        "Also cross-file (sink in xf_py_http.py); the cross-file layer alone does not "
        "close it because v2 has no FastMCP tool-parameter source."
    ),
    "vuln_cases:javascript/prototype_pollution.js": (
        "Object.assign(target, req.body) copies one level: a JSON-parsed __proto__ key "
        "replaces target's own prototype and never reaches Object.prototype. v2 reports "
        "deep merges and path setters only."
    ),
    "ts_agent_cases:mcp_oauth_open (fixed)": (
        "The protocol allowlist is a guard for open() only, not for the command class "
        "(an https: URL can still carry shell text to exec), and the guard check is per "
        "class, so the fixed twin is still reported."
    ),
}

HIGH = ("high", "critical")


def cwe_class(cwe: object) -> int | None:
    """The v2 class (keyed by its CWE) a declared CWE belongs to, or None."""
    number = v1bench._declared_cwe(cwe) if cwe is not None else None
    for key, members in V2_CLASS_CWES.items():
        if number in members:
            return key
    return None


@dataclass(frozen=True)
class _Named:
    value: str


@dataclass(frozen=True)
class V2Finding:
    """A rowan2 finding shaped like the v1 Finding attributes benchmark.py reads."""

    file_path: str
    start_line: int
    rule_id: str
    cwe: int
    severity: _Named
    message: str
    category: _Named = field(default=_Named(""))  # never equals a v1 category
    flow: tuple[tuple[str, int], ...] = ()  # (absolute file, line) of every flow step

    @property
    def cwe_ids(self) -> list[int]:
        return sorted(V2_CLASS_CWES.get(self.cwe, {self.cwe}))

    def reported_rule_ids(self) -> set[str]:
        return {self.rule_id}


def entry_rule_ids(finding, expected_ids: list[str], cwe: object) -> set[str]:
    """Rule ids `finding` counts as reporting when scoring one entry.

    v1 findings keep their own ids. A v2 finding stands in for the entry's
    expected ids when its class matches the entry's CWE class, or for any
    class when the entry declares no CWE.
    """
    if not isinstance(finding, V2Finding):
        return set(finding.reported_rule_ids())
    if cwe is None or cwe_class(cwe) == cwe_class(finding.cwe):
        return set(expected_ids)
    return {finding.rule_id}


def locations(finding) -> tuple[tuple[str, int], ...]:
    """Where a finding sits: v1's anchor line, or every step of a v2 flow.
    v1's cross-file rules anchor at the caller's call line; a v2 finding
    anchors at the sink and carries the call line as a flow step."""
    if isinstance(finding, V2Finding):
        return finding.flow
    return ((finding.file_path, finding.start_line),)


def is_cross_file(finding) -> bool:
    """v1: a CF-* rule. v2 has no such rule; its stand-in is a flow that
    spans more than one file."""
    if isinstance(finding, V2Finding):
        return len({path for path, _ in finding.flow}) > 1
    return bool(finding.reported_rule_ids() & v1bench._CROSS_FILE_RULE_IDS)


def is_high(finding) -> bool:
    return finding.severity.value in HIGH


# ---------------------------------------------------------------------------
# Scanners
# ---------------------------------------------------------------------------

_V2_COVERAGE_FAILURES: dict[str, list[str]] = {}
_V2_VERSIONS: set[tuple[str, str]] = set()


def rowan2_json(target: Path) -> dict:
    """Run whatever `rowan scan TARGET -f json` (v2) does at run time, so the
    score follows the CLI as the scan behind it changes."""
    binary = str(PROJECT_ROOT / ".venv" / "bin" / "rowan")
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [binary, "scan", str(target), "-f", "json"], capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{binary} scan {target} exited {proc.returncode}: {proc.stderr.strip()}"
        )
    doc = json.loads(proc.stdout)
    _V2_VERSIONS.add((doc["engine_version"], doc["rules_version"]))
    for cov in doc.get("coverage", {}).values():
        if cov.get("failed_files"):
            _V2_COVERAGE_FAILURES[_rel(target)] = list(cov["failed_files"])
    return doc


def scan_v2(target: Path) -> list[V2Finding]:
    target = target.resolve()
    root = target if target.is_dir() else target.parent
    return [
        V2Finding(
            file_path=str(root / f["flow"][-1]["file"]),
            start_line=f["flow"][-1]["line"],
            rule_id=f["rule"],
            cwe=int(f["cwe"].split("-")[1]),
            severity=_Named(f["severity"]),
            message=f["message"],
            flow=tuple((str(root / step["file"]), step["line"]) for step in f["flow"]),
        )
        for f in rowan2_json(target)["findings"]
    ]


def provenance() -> dict:
    """What was scored: the commit, any uncommitted rowan2/ files, and the
    engine and rules versions the CLI reported."""
    git = ["git", "-C", str(PROJECT_ROOT)]
    head = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True)  # noqa: S603
    status = subprocess.run(  # noqa: S603
        [*git, "status", "--porcelain", "--", "rowan2"], capture_output=True, text=True
    )
    return {
        "commit": head.stdout.strip(),
        "uncommitted_rowan2": sorted(line[3:] for line in status.stdout.splitlines()),
        "versions": [{"engine": e, "rules": r} for e, r in sorted(_V2_VERSIONS)],
    }


def scan_v1(target: Path, **config) -> list:
    findings, degraded = v1bench._scan_dir_retrying(target, **config)
    if degraded:
        raise RuntimeError(f"v1 scan of {target} degraded: {'; '.join(degraded.values())}")
    return findings


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def _case_rel(path: str, case_dir: Path) -> str:
    return Path(path).resolve().relative_to(case_dir.resolve()).as_posix()


def _by_basename(findings: list) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(Path(f.file_path).name, []).append(f)
    return out


def _neg_counts(findings: list) -> dict:
    return {"any": len(findings), "high": sum(1 for f in findings if is_high(f))}


# ---------------------------------------------------------------------------
# Corpus scorers. Each returns rows: {"id", "role", "cwe", "found", ...}.
# role is "positive" (counts for recall), "negative" (decoy, fixed twin or
# clean case), or "known_gap" (recorded, never gated, as in benchmark.py).
# For negatives "found" is the corpus's own false-positive rule, and
# "any"/"high" count every finding of any class on the negative code.
# ---------------------------------------------------------------------------


def score_vuln_cases(engine: str) -> list[dict]:
    """benchmark.run_vuln_cases on the Python, JavaScript and Go cases: basename,
    then expected rule id or category, then the CWE-class fallback
    (`_score_vuln_cases`). v1 is scanned regex-only (the gated run) and
    taint-on; an entry counts as found by v1 if either run credits it."""
    manifest = json.loads((GT / "vuln_cases" / "manifest.json").read_text(encoding="utf-8"))
    rows = []
    for language in ("python", "javascript", "go"):
        cases = [c for c in manifest["cases"] if c["language"] == language]
        rows += _score_vuln_language(engine, cases, GT / "vuln_cases" / language)
    return rows


def _score_vuln_language(engine: str, cases: list[dict], target: Path) -> list[dict]:
    runs = (
        {"regex": scan_v1(target, no_taint=True), "taint": scan_v1(target)}
        if engine == "v1"
        else {"v2": scan_v2(target)}
    )
    scored = {name: v1bench._score_vuln_cases(f, {"cases": cases}) for name, f in runs.items()}
    rows = []
    for i, case in enumerate(cases):
        hits = {name: results[i] for name, results in scored.items()}
        rows.append(
            {
                "id": case["file"],
                "role": "positive",
                "cwe": case.get("cwe"),
                "pool": case.get("pool", "regression"),
                "found": any(r.found for r in hits.values()),
                "found_in": sorted(name for name, r in hits.items() if r.found),
                "matched_rule_ids": sorted({x for r in hits.values() for x in r.matched_rule_ids}),
            }
        )
    return rows


def score_ai_cases(engine: str) -> list[dict]:
    """benchmark.run_ai_cases on the Python cases: a finding carrying the
    expected rule id in the case's basename."""
    cases = [
        c for c in v1bench.load_ai_cases_manifest(GT / "ai_cases") if c["language"] == "python"
    ]
    scan = scan_v1 if engine == "v1" else scan_v2
    by_file = _by_basename(scan(GT / "ai_cases" / "python"))
    rows = []
    for case in cases:
        expected = case["expected_rule_id"]
        matched = [
            f
            for f in by_file.get(Path(case["file"]).name, [])
            if expected.lower()
            in {r.lower() for r in entry_rule_ids(f, [expected], case.get("cwe"))}
        ]
        rows.append(
            {
                "id": case["file"],
                "role": "positive",
                "cwe": case.get("cwe"),
                "pool": case.get("pool", "regression"),
                "found": bool(matched),
                "matched_rule_ids": sorted({f.rule_id for f in matched}),
            }
        )
    return rows


def score_cross_file(engine: str) -> list[dict]:
    """benchmark.run_cross_file_cases on the Python cases, each dir its own
    root. detect: every listed line in caller_file carries the case's rule id
    (CF-SINK-001 unless stated). clean: no CF-* finding anywhere. See
    `is_cross_file` and `locations` for the v2 stand-ins."""
    manifest = json.loads((GT / "cross_file" / "manifest.json").read_text(encoding="utf-8"))
    scan = scan_v1 if engine == "v1" else scan_v2
    rows = []
    for case in manifest["cases"]:
        if case.get("language") != "python":
            continue
        case_dir = GT / "cross_file" / case["dir"]
        findings = scan(case_dir)
        rule_id = case.get("rule_id", "CF-SINK-001")
        cf = [f for f in findings if is_cross_file(f)]
        caller_lines = sorted(
            line
            for f in cf
            if rule_id in entry_rule_ids(f, [rule_id], None)
            for path, line in locations(f)
            if _case_rel(path, case_dir) == case["caller_file"]
        )
        row = {"id": case["dir"], "cwe": None, "defect": case.get("defect", "")}
        if case["expected"] == "detect":
            row.update(role="positive", found=all(n in caller_lines for n in case["lines"]))
        else:
            row.update(role="negative", found=bool(cf), **_neg_counts(findings))
        rows.append(row)
    return rows


def score_second_order(engine: str) -> list[dict]:
    """benchmark.run_second_order_cases: each dir its own root; a hit is a
    CF-SINK-001/CF-RETURN-001 finding anywhere in reader_file (for v2, a
    class-matching finding whose flow passes through reader_file)."""
    manifest = json.loads((GT / "second_order" / "manifest.json").read_text(encoding="utf-8"))
    scan = scan_v1 if engine == "v1" else scan_v2
    ids = sorted(v1bench._SECOND_ORDER_RULE_IDS)
    rows = []
    for case in manifest["cases"]:
        case_dir = GT / "second_order" / case["dir"]
        findings = scan(case_dir)
        found = any(
            entry_rule_ids(f, ids, case.get("cwe")) & v1bench._SECOND_ORDER_RULE_IDS
            and any(_case_rel(path, case_dir) == case["reader_file"] for path, _ in locations(f))
            for f in findings
        )
        row = {"id": case["dir"], "cwe": case.get("cwe"), "found": found}
        if case["expected"] == "detect":
            row["role"] = "positive"
        elif case["expected"] == "known_gap":
            row["role"] = "known_gap"
        else:
            row.update(role="negative", **_neg_counts(findings))
        rows.append(row)
    return rows


def _score_pairs(corpus: str, engine: str, subdir: str = "python") -> list[dict]:
    """benchmark._run_framework_pair_cases: the expected rule id anywhere in
    the vulnerable basename is a hit, and in the fixed basename an FP."""
    corpus_dir = GT / corpus
    manifest = json.loads((corpus_dir / "manifest.json").read_text(encoding="utf-8"))
    scan = scan_v1 if engine == "v1" else scan_v2
    by_file = _by_basename(scan(corpus_dir / subdir))
    rows = []
    for case in manifest["cases"]:
        expected = case["expected_rule_id"].lower()

        def hit(fixture: str, case=case, expected=expected) -> bool:
            return any(
                expected
                in {
                    r.lower()
                    for r in entry_rule_ids(f, [case["expected_rule_id"]], case.get("cwe"))
                }
                for f in by_file.get(Path(fixture).name, [])
            )

        fixed = by_file.get(Path(case["fixed"]).name, [])
        rows.append(
            {
                "id": case["id"],
                "role": "positive",
                "cwe": case.get("cwe"),
                "found": hit(case["vulnerable"]),
            }
        )
        rows.append(
            {
                "id": case["id"] + " (fixed)",
                "role": "negative",
                "cwe": case.get("cwe"),
                "found": hit(case["fixed"]),
                **_neg_counts(fixed),
            }
        )
    return rows


def score_framework_cases(engine: str) -> list[dict]:
    return _score_pairs("framework_cases", engine)


def score_py_agent_cases(engine: str) -> list[dict]:
    return _score_pairs("py_agent_cases", engine)


def score_ts_agent_cases(engine: str) -> list[dict]:
    return _score_pairs("ts_agent_cases", engine, subdir="typescript")


def score_ai_apps(engine: str) -> list[dict]:
    """benchmark.run_ai_apps on the Python, Go and Java apps: a vuln is hit when a finding
    with one of its expected rule ids lands in its sink file within
    AI_APPS_SINK_WINDOW lines of line_hint; a decoy is an FP when one lands
    inside the decoy's symbol (file-wide when the symbol is not a function)."""
    languages = ("python", "go", "java")
    return [row for language in languages for row in _score_ai_app(engine, language)]


def _score_ai_app(engine: str, language: str) -> list[dict]:
    app_dir = GT / "ai_apps" / language
    gt = yaml.safe_load((app_dir / "ground_truth.yaml").read_text(encoding="utf-8"))
    scan = scan_v1 if engine == "v1" else scan_v2
    findings = scan(app_dir)
    cwe_by_id = {v["id"]: v.get("cwe") for v in gt.get("vulnerabilities", [])}

    def index(expected: list[str], cwe: object) -> list[tuple[str, int, str]]:
        return [
            (f.file_path, f.start_line, r)
            for f in findings
            for r in sorted(entry_rule_ids(f, expected, cwe))
        ]

    rows = []
    for v in gt.get("vulnerabilities", []):
        sink = v.get("sink", {})
        expected = v.get("expected_rule_ids", []) or []
        hit = v1bench._ai_app_hit(
            index(expected, v.get("cwe")), sink.get("file", ""), sink.get("line_hint"), expected
        )
        rows.append(
            {
                "id": v["id"],
                "role": "positive",
                "cwe": v.get("cwe"),
                "tier": v.get("tier"),
                "found": hit,
            }
        )
    for d in gt.get("decoys", []):
        loc = d.get("location", {})
        expected = d.get("expected_rule_ids", []) or []
        resembled = re.match(r"((?:PY|GO|JA)-\d+)", str(d.get("resembles", "")))
        cwe = cwe_by_id.get(resembled.group(1)) if resembled else None
        fp = v1bench._ai_app_decoy_fp(
            index(expected, cwe), app_dir, loc.get("file", ""), loc.get("symbol"), expected
        )
        inside = [
            f
            for f in findings
            if v1bench._ai_app_decoy_fp(
                [(f.file_path, f.start_line, "ANY")],
                app_dir,
                loc.get("file", ""),
                loc.get("symbol"),
                ["ANY"],
            )
        ]
        rows.append(
            {"id": d["id"], "role": "negative", "cwe": cwe, "found": fp, **_neg_counts(inside)}
        )
    return rows


CORPORA = {
    "vuln_cases": score_vuln_cases,
    "ai_cases": score_ai_cases,
    "cross_file": score_cross_file,
    "second_order": score_second_order,
    "framework_cases": score_framework_cases,
    "py_agent_cases": score_py_agent_cases,
    "ts_agent_cases": score_ts_agent_cases,
    "ai_apps": score_ai_apps,
}


# ---------------------------------------------------------------------------
# Merge, reasons, summary
# ---------------------------------------------------------------------------


def miss_reason(corpus: str, row: dict) -> str:
    """Reason for an entry v1 finds and v2 misses. Each such entry was read
    and these rules held for all of them: cross-file corpora and tier-3 apps
    need the cross-file layer; a CWE outside v2's classes is out of scope;
    the rest have a source v2 does not model (plain function parameters,
    FastMCP/Pydantic AI/OpenAI Agents/ADK tool and output shapes) or a sink it
    does not model (framework loaders, from_pretrained)."""
    if corpus in ("cross_file", "second_order") or row.get("tier") == 3:
        return CROSS_FILE
    if cwe_class(row.get("cwe")) is None:
        return NOT_IN_SCOPE
    return MISSING


_PER_ENGINE = ("found", "any", "high", "found_in", "matched_rule_ids")


def merge(corpus: str, v1_rows: list[dict], v2_rows: list[dict]) -> dict:
    v2_by_id = {r["id"]: r for r in v2_rows}
    entries = []
    for r1 in v1_rows:
        r2 = v2_by_id[r1["id"]]
        entry = {k: v for k, v in r1.items() if k not in _PER_ENGINE}
        entry["v1"] = {k: r1[k] for k in _PER_ENGINE if k in r1}
        entry["v2"] = {k: r2[k] for k in _PER_ENGINE if k in r2}
        if r1["role"] == "positive" and r1["found"] and not r2["found"]:
            entry["miss_reason"] = miss_reason(corpus, r1)
        if f"{corpus}:{r1['id']}" in ENTRY_NOTES:
            entry["note"] = ENTRY_NOTES[f"{corpus}:{r1['id']}"]
        entries.append(entry)
    entries.sort(key=lambda e: (e["role"], str(e["id"])))
    return {"corpus": corpus, "summary": summarize(entries), "entries": entries}


def _recall(hits: int, total: int) -> float | None:
    return round(hits / total, 4) if total else None


def summarize(entries: list[dict]) -> dict:
    pos = [e for e in entries if e["role"] == "positive"]
    neg = [e for e in entries if e["role"] == "negative"]
    v1_hits = sum(1 for e in pos if e["v1"]["found"])
    v2_hits = sum(1 for e in pos if e["v2"]["found"])
    return {
        "entries": len(pos),
        "v1_hits": v1_hits,
        "v2_hits": v2_hits,
        "v1_recall": _recall(v1_hits, len(pos)),
        "v2_recall": _recall(v2_hits, len(pos)),
        "negatives": len(neg),
        "v1_negative_fps": sum(1 for e in neg if e["v1"]["found"]),
        "v2_negative_fps": sum(1 for e in neg if e["v2"]["found"]),
        "v2_negative_findings": sum(e["v2"]["any"] for e in neg),
        "v2_high_fps": sum(e["v2"]["high"] for e in neg),
        "v1_found_v2_missed": sum(1 for e in pos if "miss_reason" in e),
    }


def _write(name: str, doc: dict) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    (RESULTS_DIR / f"{name}.json").write_text(text, encoding="utf-8")


def _fmt(hits: int, total: int) -> str:
    return f"{hits}/{total} ({hits / total:.0%})" if total else "n/a"


def print_summary(docs: list[dict]) -> None:
    header = f"{'corpus':<16}{'entries':>8}  {'v1 recall':<14}{'v2 recall':<14}"
    print("\n" + header + f"{'v2 on negatives':>16}{'v2 High+ FP':>13}")
    totals = dict.fromkeys(("entries", "v1_hits", "v2_hits", "v2_neg", "v2_high"), 0)
    for doc in docs:
        s = doc["summary"]
        print(
            f"{doc['corpus']:<16}{s['entries']:>8}  {_fmt(s['v1_hits'], s['entries']):<14}"
            f"{_fmt(s['v2_hits'], s['entries']):<14}{s['v2_negative_findings']:>16}"
            f"{s['v2_high_fps']:>13}"
        )
        totals["entries"] += s["entries"]
        totals["v1_hits"] += s["v1_hits"]
        totals["v2_hits"] += s["v2_hits"]
        totals["v2_neg"] += s["v2_negative_findings"]
        totals["v2_high"] += s["v2_high_fps"]
    print(
        f"{'TOTAL':<16}{totals['entries']:>8}  {_fmt(totals['v1_hits'], totals['entries']):<14}"
        f"{_fmt(totals['v2_hits'], totals['entries']):<14}{totals['v2_neg']:>16}"
        f"{totals['v2_high']:>13}"
    )

    misses: dict[str, list[str]] = {}
    for doc in docs:
        for e in doc["entries"]:
            if "miss_reason" in e:
                misses.setdefault(e["miss_reason"], []).append(f"{doc['corpus']}:{e['id']}")
    total_misses = sum(len(v) for v in misses.values())
    print(f"\nv1 finds, v2 misses: {total_misses}")
    for reason in sorted(misses):
        print(f"  {reason}: {len(misses[reason])}")
        for item in misses[reason]:
            print(f"    {item}")


# ---------------------------------------------------------------------------
# clean_code
# ---------------------------------------------------------------------------


def run_clean_code(root: Path) -> dict:
    """Scan each Python clean_code repo with rowan2 and count High+ findings.
    `root` stands in for the repo root that manifest local_paths are relative
    to (benchmark.py uses PROJECT_ROOT)."""
    manifest = json.loads((GT / "clean_code" / "manifest.json").read_text(encoding="utf-8"))
    baseline = json.loads(v1bench.BASELINE_PATH.read_text(encoding="utf-8")).get("clean_code", {})
    repos = []
    for entry in manifest["repos"]:
        if "python" not in entry.get("language", ""):
            continue
        repo_path = root / entry["local_path"]
        row: dict = {"name": entry["name"], "local_path": entry["local_path"]}
        if not repo_path.is_dir():
            row["status"] = "not available"
            repos.append(row)
            continue
        print(f"  clean_code {entry['name']}: scanning", flush=True)
        doc = rowan2_json(repo_path)
        high = [f for f in doc["findings"] if f["severity"] in HIGH]
        cov = doc.get("coverage", {}).get("python", {})
        row.update(
            status="scanned",
            revision=v1bench._git_revision(repo_path),
            total=len(doc["findings"]),
            high_critical=len(high),
            files_parsed=cov.get("files_parsed", 0),
            files_failed=cov.get("files_failed", 0),
            high_findings=[
                f"{f['flow'][-1]['file']}:{f['flow'][-1]['line']} {f['rule']}" for f in high
            ],
            v1_baseline_high_critical_all_languages=baseline.get(entry["name"], {}).get(
                "high_critical"
            ),
        )
        repos.append(row)
    scanned = [r for r in repos if r["status"] == "scanned"]
    return {
        "corpus": "clean_code",
        "root": "PROJECT_ROOT" if root == PROJECT_ROOT else root.as_posix(),
        "repos": repos,
        "summary": {
            "python_repos": len(repos),
            "scanned": len(scanned),
            "v2_total": sum(r["total"] for r in scanned),
            "v2_high_critical": sum(r["high_critical"] for r in scanned),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", action="append", choices=[*CORPORA, "clean_code"])
    parser.add_argument(
        "--clean-code-root",
        type=Path,
        default=PROJECT_ROOT,
        help="directory the clean_code manifest's local_paths are relative to",
    )
    args = parser.parse_args()
    selected = args.corpus or [*CORPORA, "clean_code"]

    docs = []
    for name in CORPORA:
        if name not in selected:
            continue
        print(f"=== {name}", flush=True)
        docs.append(merge(name, CORPORA[name]("v1"), CORPORA[name]("v2")))
    for doc in docs:
        _write(doc["corpus"], {**doc, "rowan2": provenance()})
    if docs:
        print_summary(docs)
    print(f"\nrowan2 scored: {json.dumps(provenance(), sort_keys=True)}")
    if _V2_COVERAGE_FAILURES:
        print("\nv2 coverage: files not analyzed")
        for target, files in sorted(_V2_COVERAGE_FAILURES.items()):
            print(f"  {target}: {', '.join(files)}")

    if "clean_code" in selected:
        doc = run_clean_code(args.clean_code_root.resolve())
        _write("clean_code", {**doc, "rowan2": provenance()})
        s = doc["summary"]
        print(
            f"\nclean_code: {s['scanned']}/{s['python_repos']} Python repos scanned, "
            f"v2 findings {s['v2_total']}, v2 High+ {s['v2_high_critical']}"
        )
        for r in doc["repos"]:
            if r["status"] != "scanned":
                print(f"  {r['name']}: {r['status']} ({r['local_path']})")
            elif r["high_critical"]:
                print(f"  {r['name']}: {r['high_critical']} High+")
    return 0


if __name__ == "__main__":
    sys.exit(main())
