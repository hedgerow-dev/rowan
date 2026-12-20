#!/usr/bin/env python3
"""Run only the tests a change can affect (the inner loop, not the merge gate).

Reads the files changed against a base (default: main, plus uncommitted and
untracked files), maps each to test selections with the table below, and runs
pytest on the union. A changed file the table does not know falls back to the
whole suite, so a gap in the table costs time, never coverage.

    uv run python scripts/fasttest.py            # changed vs main, run
    uv run python scripts/fasttest.py --dry-run  # print the pytest command only
    uv run python scripts/fasttest.py --base HEAD~1 -n 2
"""

from __future__ import annotations

import argparse
import fnmatch
import subprocess
import sys

T = "tests/v2/"
# The in-file fixture tests: one scan of tests/v2/fixtures/rules, then asserts.
RULE_FIXTURES = [f"{T}test_rules.py"]
CROSSFILE_PY = [f"{T}test_crossfile.py", f"{T}test_resolve_py.py", *RULE_FIXTURES]

# (glob, test selections). First match wins; order specific before general.
MAP: list[tuple[str, list[str]]] = [
    ("rowan2/specs/stores.yaml", [f"{T}test_stores.py", *RULE_FIXTURES]),
    # Inner loop only: the cross-file suites also read the specs; pre-merge runs them.
    ("rowan2/specs/*", RULE_FIXTURES),
    (f"{T}fixtures/rules/*", RULE_FIXTURES),
    (f"{T}fixtures/crossfile/*", [f"{T}test_crossfile.py"]),
    (f"{T}fixtures/crossfile_go/*", [f"{T}test_crossfile_go.py"]),
    (f"{T}fixtures/crossfile_ts/*", [f"{T}test_crossfile_ts.py"]),
    (f"{T}fixtures/guards/*", [f"{T}test_guards.py"]),
    (f"{T}fixtures/resolve/*", [f"{T}test_resolve_py.py"]),
    (f"{T}fixtures/resolve_ts/*", [f"{T}test_resolve_ts.py"]),
    (f"{T}fixtures/stores/*", [f"{T}test_stores.py"]),
    (f"{T}fixtures/agent/*", [f"{T}test_agents.py"]),
    (f"{T}fixtures/vulndata/*", [f"{T}test_vulndata.py"]),
    (f"{T}fixtures/cvss4_*", [f"{T}test_sca.py"]),
    (f"{T}test_*.py", ["<self>"]),
    ("rowan2/crossfile.py", CROSSFILE_PY),
    ("rowan2/resolve_py.py", CROSSFILE_PY),
    ("rowan2/resolve_go.py", [f"{T}test_crossfile_go.py", f"{T}test_authz.py"]),
    ("rowan2/resolve_ts.py", [f"{T}test_crossfile_ts.py", f"{T}test_resolve_ts.py"]),
    ("rowan2/ts/*", [f"{T}test_crossfile_ts.py", f"{T}test_resolve_ts.py"]),
    ("rowan2/guards.py", [f"{T}test_guards.py"]),
    ("rowan2/stores.py", [f"{T}test_stores.py"]),
    ("rowan2/agents.py", [f"{T}test_agents.py"]),
    ("rowan2/authz.py", [f"{T}test_authz.py"]),
    ("rowan2/deps.py", [f"{T}test_deps.py"]),
    ("rowan2/sca.py", [f"{T}test_sca.py", f"{T}test_deps.py"]),
    ("rowan2/cvss4.py", [f"{T}test_sca.py"]),
    ("rowan2/vulndata.py", [f"{T}test_vulndata.py"]),
    ("rowan2/data/vuln_symbols.json", [f"{T}test_vulndata.py"]),
    ("scripts/build_vuln_symbols.py", [f"{T}test_vulndata.py"]),
    ("rowan2/versions.py", [f"{T}test_versions.py"]),
    ("rowan2/diff.py", [f"{T}test_diff.py"]),
    ("rowan2/models.py", [f"{T}test_models.py"]),
    ("rowan2/mcp_server.py", [f"{T}test_mcp_server.py"]),
    ("rowan2/install_opengrep.py", [f"{T}test_install_opengrep.py", f"{T}test_opengrep.py"]),
    ("rowan2/export_schema.py", [f"{T}test_schema.py"]),
    ("scripts/v2_score.py", [f"{T}test_v2_score.py"]),
    # Docs, CI config and benchmark output change no test result.
    ("*.md", []),
    ("docs/*", []),
    ("benchmark/results/*", []),
    ("spikes/*", []),
    ("scripts/fasttest.py", []),
    (".github/*", []),
    (".gitignore", []),
    (".pre-commit-hooks.yaml", []),
    ("action.yml", []),
]
# Anything else (scan.py, opengrep.py, rules.py, schema.py, cli.py, pyproject,
# uv.lock, conftest.py) can change every result: run everything.
FULL = [T]


def changed(base: str) -> list[str]:
    def git(*args: str) -> list[str]:
        out = subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout  # noqa: S603, S607
        return [line for line in out.splitlines() if line]

    merge_base = git("merge-base", base, "HEAD")[0]
    files = git("diff", "--name-only", merge_base)  # committed and uncommitted
    files += git("ls-files", "--others", "--exclude-standard")
    return sorted(set(files))


def select(files: list[str]) -> tuple[list[str], list[str]]:
    """The pytest paths to run, and the files that forced the full suite."""
    paths: set[str] = set()
    unknown = []
    for f in files:
        for pattern, tests in MAP:
            if fnmatch.fnmatch(f, pattern):
                paths.update(f if t == "<self>" else t for t in tests)
                break
        else:
            unknown.append(f)
    if unknown:
        return FULL, unknown
    return sorted(paths), []


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="main")
    ap.add_argument("-n", default="2", help="pytest-xdist workers (0 for none)")
    ap.add_argument("--dry-run", action="store_true")
    args, extra = ap.parse_known_args()

    files = changed(args.base)
    paths, unknown = select(files)
    print(f"{len(files)} changed file(s) vs {args.base}")
    if unknown:
        print(
            "full suite, unmapped:", ", ".join(unknown[:5]) + (" ..." if len(unknown) > 5 else "")
        )
    if not paths:
        print("nothing to test")
        return 0
    cmd = ["pytest", *paths, "-q", "-o", "addopts="]
    if args.n != "0":
        # loadfile keeps a module's tests on one worker, so a module-scoped scan
        # fixture (test_rules.fixture_scan) runs once, not once per worker.
        cmd += ["-n", args.n, "--dist", "loadfile"]
    cmd += extra
    print(" ".join(cmd))
    if args.dry_run:
        return 0
    return subprocess.run(cmd, check=False).returncode  # noqa: S603


if __name__ == "__main__":
    sys.exit(main())
