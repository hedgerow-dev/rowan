#!/usr/bin/env python3
"""Check a Rowan v2 JSON scan report against benchmark/precision_gate.json.

Exits 0 on a clean pass, 1 on any gate failure (wrong revision, incomplete or
filtered report, or unadjudicated high/critical finding), and 2 on invalid
CLI inputs or unreadable files.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

HIGH_SEVERITIES = frozenset({"high", "critical"})
DEFAULT_GATE_PATH = Path("benchmark/precision_gate.json")


def _load_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read {label} {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {label} {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} {path} must be a JSON object")
    return data


def _sink_key(finding: dict[str, Any]) -> str | None:
    rule = finding.get("rule") or finding.get("rule_id")
    if not isinstance(rule, str) or not rule:
        return None
    flow = finding.get("flow")
    if isinstance(flow, list) and flow and isinstance(flow[-1], dict):
        sink = flow[-1]
        path = sink.get("file")
        line = sink.get("line")
    else:
        path = finding.get("file") or finding.get("path")
        line = finding.get("line")
    if isinstance(path, str) and path and isinstance(line, int):
        return f"{rule}:{path}:{line}"
    return None


def _finding_keys(finding: dict[str, Any]) -> set[str]:
    keys: set[str] = set()
    for field in ("id", "fingerprint"):
        value = finding.get(field)
        if isinstance(value, str) and value:
            keys.add(value)
    sink_key = _sink_key(finding)
    if sink_key is not None:
        keys.add(sink_key)
    return keys


def _describe_finding(finding: dict[str, Any]) -> str:
    sev = str(finding.get("severity", "unknown")).upper()
    fid = finding.get("id") or finding.get("fingerprint") or "no-id"
    sink_key = _sink_key(finding)
    if sink_key is not None:
        return f"{sev} {fid} ({sink_key})"
    rule = finding.get("rule") or finding.get("rule_id") or "unknown-rule"
    return f"{sev} {fid} ({rule})"


def evaluate_report(
    report: dict[str, Any],
    repo_key: str,
    repo_entry: dict[str, Any],
    revision: str | None = None,
) -> list[str]:
    """Return a list of gate failure messages (empty list means pass)."""
    failures: list[str] = []

    pinned = str(repo_entry.get("revision", "")).strip().lower()
    if revision is not None:
        actual = revision.strip().lower()
        if not pinned or not actual.startswith(pinned):
            failures.append(
                f"revision mismatch for {repo_key}: got {revision!r}, expected prefix {repo_entry.get('revision')!r}"
            )

    coverage = report.get("coverage")
    if not isinstance(coverage, dict):
        raise ValueError("report JSON is missing object field 'coverage'")
    for lang, entry in sorted(coverage.items()):
        if not isinstance(entry, dict):
            raise ValueError(f"coverage.{lang} must be a JSON object")
        bounds_hit = entry.get("bounds_hit", 0)
        if isinstance(bounds_hit, int) and bounds_hit > 0:
            failures.append(f"incomplete/filtered report: coverage.{lang}.bounds_hit={bounds_hit}")
        timed_out = entry.get("runs_timed_out", 0)
        if isinstance(timed_out, int) and timed_out > 0:
            failures.append(
                f"incomplete/filtered report: coverage.{lang}.runs_timed_out={timed_out}"
            )

    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("report JSON is missing list field 'findings'")

    adjudicated_raw = repo_entry.get("adjudicated_high", [])
    if not isinstance(adjudicated_raw, list):
        raise ValueError(f"gate repos.{repo_key}.adjudicated_high must be a list")
    adjudicated = {str(item) for item in adjudicated_raw if isinstance(item, str) and item}

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = str(finding.get("severity", "")).lower()
        if severity not in HIGH_SEVERITIES:
            continue
        if not (_finding_keys(finding) & adjudicated):
            failures.append(f"unadjudicated finding: {_describe_finding(finding)}")

    return failures


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate a Rowan v2 JSON scan report against the precision gate."
    )
    parser.add_argument("report_json", type=Path, help="Path to Rowan v2 JSON scan report.")
    parser.add_argument("repo_key", help="Repository key under gate['repos'].")
    parser.add_argument(
        "--gate",
        type=Path,
        default=DEFAULT_GATE_PATH,
        help="Path to precision_gate.json (default: benchmark/precision_gate.json).",
    )
    parser.add_argument(
        "--revision",
        default=None,
        help="Scanned git SHA to verify against the pinned revision prefix.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        gate = _load_json_object(args.gate, "gate file")
        repos = gate.get("repos")
        if not isinstance(repos, dict):
            raise ValueError(f"gate file {args.gate} is missing object field 'repos'")
        repo_entry = repos.get(args.repo_key)
        if not isinstance(repo_entry, dict):
            raise ValueError(f"unknown repo key {args.repo_key!r} in {args.gate}")
        report = _load_json_object(args.report_json, "report file")
        failures = evaluate_report(report, args.repo_key, repo_entry, revision=args.revision)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if failures:
        print(f"precision gate FAILED for {args.repo_key}:", file=sys.stderr)
        for msg in failures:
            print(f"  - {msg}", file=sys.stderr)
        return 1

    print(f"precision gate PASSED for {args.repo_key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
