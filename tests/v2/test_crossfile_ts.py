"""The cross-file layer on TypeScript (rowan2.crossfile through rowan2.scan, edges
from rowan2.resolve_ts).

Each case under fixtures/crossfile_ts/ is scanned as its own repo. A vulnerable case
marks each expected sink line with `// expect: <source_kind>`; a case without markers
must stay clean. Without Opengrep or a Node runtime everything skips.
"""

import re
from functools import cache
from pathlib import Path

import pytest

from rowan2 import crossfile, opengrep, resolve_ts
from rowan2.resolve_ts import ResolverError, find_node
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import ScanResult, Severity, StepKind, to_canonical_json

FIXTURES = Path(__file__).parent / "fixtures" / "crossfile_ts"
EXPECT = re.compile(r"//\s*expect:\s*(\w+)")


def _have_node() -> bool:
    try:
        find_node()
    except ResolverError:
        return False
    return True


needs_engines = pytest.mark.skipif(
    opengrep.find_opengrep() is None or not _have_node(),
    reason="needs Opengrep and a Node runtime (set ROWAN2_NODE)",
)


@cache
def _scan(case: str) -> ScanResult:
    return scan(FIXTURES / case, load_rules())


def _expected(case: str) -> set[tuple[str, int, str]]:
    marks = set()
    for f in sorted((FIXTURES / case).rglob("*.ts")):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = EXPECT.search(line)
            if m:
                marks.add((f.relative_to(FIXTURES / case).as_posix(), n, m.group(1)))
    return marks


def _got(result: ScanResult) -> set[tuple[str, int, str]]:
    return {(f.sink.file, f.sink.line, f.source_kind.value) for f in result.findings}


def _files(finding) -> list[str]:
    out: list[str] = []
    for step in finding.flow:
        if not out or out[-1] != step.file:
            out.append(step.file)
    return out


@needs_engines
@pytest.mark.parametrize(
    "case",
    [
        "two_file",
        "typed_receiver",
        "reexport",
        "safe_twin",
        "name_match",
        "lookup_result",
        "override_interface",
        "override_abstract",
        "rest_param",
    ],
)
def test_case_finds_exactly_the_marked_sinks(case):
    assert _got(_scan(case)) == _expected(case)


@needs_engines
def test_two_file_flow_walks_source_to_sink_through_the_call():
    (f,) = _scan("two_file").findings
    assert f.rule == "ts-command-injection.http_input"
    assert _files(f) == ["app.ts", "shell.ts"]
    assert f.flow[0].kind == StepKind.source
    assert f.flow[-1].kind == StepKind.sink
    assert [s.note for s in f.flow if s.note] == ["argument to shell.runShell"]
    assert f.assumptions == []
    assert f.severity == Severity.critical


@needs_engines
def test_typed_receiver_picks_the_receivers_class():
    # Two classes have a `usage` method; only DiskService's reaches a shell.
    (f,) = _scan("typed_receiver").findings
    assert _files(f) == ["app.ts", "service.ts"]
    assert [s.note for s in f.flow if s.note] == [
        "argument to service.DiskService.usage",
        "argument to service.DiskService.run",
    ]


@needs_engines
def test_reexport_is_followed_to_the_definition():
    (f,) = _scan("reexport").findings
    assert _files(f) == ["app.ts", "lib/files.ts"]
    assert [s.note for s in f.flow if s.note] == ["argument to lib.files.readWorkspace"]


@needs_engines
def test_name_match_edge_adds_an_assumption_and_lowers_severity():
    (f,) = _scan("name_match").findings
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [("name-match-call", "app.ts", 9)]
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


@needs_engines
def test_interface_call_reaches_the_implementation_with_an_assumption():
    (f,) = _scan("override_interface").findings
    assert _files(f) == ["app.ts", "shell.ts"]
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [("override-call", "app.ts", 8)]
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


@needs_engines
def test_this_call_looks_only_below_the_callers_class():
    # this.exec in Tool may run ShellTool's exec; in EchoTool it runs EchoTool's own, so
    # the /echo route reaches no shell.
    (f,) = _scan("override_abstract").findings
    assert (f.flow[0].file, f.flow[0].line) == ("app.ts", 9)
    assert _files(f) == ["app.ts", "base.ts", "tools.ts"]
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [("override-call", "base.ts", 5)]


def _concrete_base(root: Path) -> Path:
    (root / "store.ts").write_text(
        "export class Store {\n  save(x: string): string {\n    return x;\n  }\n}\n",
        encoding="utf-8",
    )
    (root / "shell.ts").write_text(
        'import { execSync } from "child_process";\n'
        'import { Store } from "./store.js";\n'
        "\n"
        "class ShellStore extends Store {\n"
        "  save(x: string): string {\n"
        "    return execSync(x).toString();\n"
        "  }\n"
        "}\n"
        "\n"
        "export function make(): Store {\n"
        "  return new ShellStore();\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "app.ts").write_text(
        'import express from "express";\n'
        'import { make } from "./shell.js";\n'
        "\n"
        "const app = express();\n"
        "\n"
        'app.get("/s", (req, res) => {\n'
        "  res.send(make().save(req.query.x));\n"
        "});\n",
        encoding="utf-8",
    )
    return root


@needs_engines
def test_a_sink_in_an_override_is_reached_however_many_overrides_there_are(tmp_path, monkeypatch):
    # Back from the sink in the override to the call is one edge: the cap on overrides
    # (crossfile.MAX_TARGETS) only stops the walk into all of their return values.
    root = _concrete_base(tmp_path)
    before = scan(root, load_rules())
    assert _got(before) == {("shell.ts", 6, "http_input")}
    monkeypatch.setattr(crossfile, "MAX_TARGETS", 0)
    after = scan(root, load_rules())
    assert _got(after) == _got(before)


@needs_engines
def test_a_bound_hit_only_on_an_override_path_is_not_a_gap(monkeypatch):
    monkeypatch.setattr(crossfile, "MAX_ROUNDS", 0)
    rules = load_rules()
    assert scan(FIXTURES / "override_interface", rules).coverage["typescript"].bounds_hit == 0
    assert scan(FIXTURES / "two_file", rules).coverage["typescript"].bounds_hit > 0


@needs_engines
def test_cross_file_scan_is_byte_identical_across_runs():
    rules = load_rules()
    first = to_canonical_json(scan(FIXTURES / "two_file", rules))
    second = to_canonical_json(scan(FIXTURES / "two_file", rules, cache=False))
    assert first == second


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_missing_node_is_a_coverage_gap(monkeypatch):
    monkeypatch.setenv("ROWAN2_NODE", "/nonexistent/node")
    result = scan(FIXTURES / "two_file", load_rules())
    assert result.findings == []
    # Every call counts as unresolved, by name tokens before a parenthesis: app.ts 4,
    # shell.ts 2 and its function declaration.
    assert result.coverage["typescript"].calls_unresolved == 7
    assert "typescript" not in result.engine_version


@needs_engines
def test_python_opaque_name_does_not_sanitize_typescript(tmp_path):
    # `join` is a repo function in Python, so its calls are opaque there. In TypeScript
    # `path.join` is a library call that passes the request's taint on to the sink.
    (tmp_path / "helpers.py").write_text("def join(parts):\n    return parts\n", encoding="utf-8")
    (tmp_path / "main.py").write_text(
        'from helpers import join\n\n\ndef main():\n    return join("a")\n', encoding="utf-8"
    )
    (tmp_path / "app.ts").write_text(
        'import express from "express";\n'
        'import path from "path";\n'
        'import { execSync } from "child_process";\n'
        "\n"
        "const app = express();\n"
        "\n"
        'app.get("/run", (req, res) => {\n'
        '  const cmd = path.join("/opt/tools", req.query.tool);\n'
        "  res.send(execSync(cmd).toString());\n"
        "});\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules())
    assert ("app.ts", 9, "http_input") in _got(result)


@needs_engines
def test_a_name_matched_call_does_not_hide_a_library_sink(tmp_path):
    # db is untyped, so db.query is matched by name to Store.query, the one repo method
    # of that name. That guess must not make `query` a repo call everywhere: here it is
    # pg's, and its SQL argument is a sink.
    (tmp_path / "app.js").write_text(
        'const express = require("express");\n'
        'const { Pool } = require("pg");\n'
        "\n"
        "const app = express();\n"
        "const pools = [new Pool()];\n"
        "\n"
        'app.get("/q", (req, res) => {\n'
        "  for (const db of pools) {\n"
        '    db.query("SELECT * FROM t WHERE x = \'" + req.query.x + "\'");\n'
        "  }\n"
        "});\n",
        encoding="utf-8",
    )
    (tmp_path / "store.js").write_text(
        "class Store {\n  query(q) {\n    return q.length;\n  }\n}\n\n"
        'function use() {\n  return new Store().query("x");\n}\n\n'
        "module.exports = { Store, use };\n",
        encoding="utf-8",
    )
    assert ("app.js", 9, "http_input") in _got(scan(tmp_path, load_rules()))


@needs_engines
def test_a_timed_out_source_search_counts_as_a_bound(tmp_path, monkeypatch):
    (tmp_path / "app.js").write_text(
        'const { exec } = require("child_process");\n'
        'const app = require("express")();\n'
        "app.get('/x', (req, res) => { exec('ls'); });\n",
        encoding="utf-8",
    )
    real = crossfile._run

    def run(binary, root, files, rules, timeout, jobs=1):
        if any(r["id"].startswith("xf-kind.") for r in rules):
            return None  # the source search hit its timeout
        return real(binary, root, files, rules, timeout, jobs=jobs)

    monkeypatch.setattr(crossfile, "_run", run)
    coverage = scan(tmp_path, load_rules()).coverage
    assert (coverage["javascript"].bounds_hit, coverage["typescript"].bounds_hit) == (1, 0)


@needs_engines
def test_minified_bundles_are_left_out_of_the_cross_file_layer(tmp_path, monkeypatch):
    """The in-file scan reports a minified bundle as not analyzed; the resolver, the
    source search and the rounds leave it out too, and it is counted once."""
    source = 'const app = require("express")();\napp.get("/", (req, res) => eval(req.query.c));\n'
    repo = tmp_path / "repo"
    (repo / "vendor").mkdir(parents=True)
    (repo / "app.js").write_text(source, encoding="utf-8")
    (repo / "vendor" / "app.min.js").write_text(source, encoding="utf-8")
    bundle = source.replace("\n", "") + "x = 1;" * 400 + "\n"
    (repo / "bundle.js").write_text(bundle, encoding="utf-8")
    assert sorted(resolve_ts.resolve_calls(repo, cache=False)[1]) == ["app.js"]
    seen = set()
    real = crossfile._run

    def run(binary, root, files, rules, timeout, jobs=1):
        seen.update(files)
        return real(binary, root, files, rules, timeout, jobs=jobs)

    monkeypatch.setattr(crossfile, "_run", run)
    result = scan(repo, load_rules())
    assert seen == {"app.js"}
    cov = result.coverage["javascript"]
    assert (cov.files_parsed, cov.files_failed, cov.bounds_hit) == (1, 2, 0)
    assert cov.failed_files == ["bundle.js", "vendor/app.min.js"]
    assert [f.sink.file for f in result.findings] == ["app.js"]


@needs_engines
def test_crossfile_ts_returning_path_helpers(tmp_path):
    (tmp_path / "helpers.js").write_text(
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        'const ASSETS_DIR = "/srv/assets";\n\n'
        "function resolveAsset(dir, assetPath) {\n"
        "  const resolved = path.resolve(dir, assetPath);\n"
        "  const realDir = fs.realpathSync(dir);\n"
        "  const realResolved = fs.realpathSync(resolved);\n"
        "  if (!realResolved.startsWith(realDir + path.sep)) return null;\n"
        "  return realResolved;\n"
        "}\n\n"
        "function validatePathInProject(root, targetPath) {\n"
        "  const resolved = path.resolve(root, targetPath);\n"
        "  const normalizedRoot = path.resolve(root) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        "    return { valid: false };\n"
        "  }\n"
        "  return { valid: true, resolved };\n"
        "}\n\n"
        "function validateLeaksRaw(root, targetPath) {\n"
        "  const resolved = path.resolve(root, targetPath);\n"
        "  const normalizedRoot = path.resolve(root) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        "    return { valid: false };\n"
        "  }\n"
        "  return { valid: true, resolved, raw: targetPath };\n"
        "}\n\n"
        "function validateWithRel(root, targetPath) {\n"
        "  const resolved = path.resolve(root, targetPath);\n"
        "  const normalizedRoot = path.resolve(root) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        "    return { valid: false };\n"
        "  }\n"
        '  return { valid: true, resolved, rel: path.relative("/other/deep", resolved) };\n'
        "}\n\n"
        "function validateWithCall(root, targetPath) {\n"
        "  const resolved = path.resolve(root, targetPath);\n"
        "  const normalizedRoot = path.resolve(root) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        "    return { valid: false };\n"
        "  }\n"
        '  return { out: path.join("/other", resolved, "sub") };\n'
        "}\n\n"
        "module.exports = { ASSETS_DIR, resolveAsset, validatePathInProject, validateLeaksRaw, validateWithRel, validateWithCall };\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        'const fs = require("fs");\n'
        'const express = require("express");\n'
        'const { ASSETS_DIR, resolveAsset, validatePathInProject, validateLeaksRaw, validateWithRel, validateWithCall } = require("./helpers");\n'
        "const app = express();\n\n"
        'app.get("/safe-asset", (req, res) => {\n'
        "  const p = resolveAsset(ASSETS_DIR, req.query.asset);\n"
        "  if (!p) return res.status(404).end();\n"
        "  res.send(fs.readFileSync(p));\n"
        "});\n\n"
        'app.get("/kept-asset-tainted-dir", (req, res) => {\n'
        '  const p = resolveAsset(req.query.dir, "a.png");\n'
        "  if (!p) return res.status(404).end();\n"
        "  res.send(fs.readFileSync(p));\n"
        "});\n\n"
        'app.get("/safe-validate", (req, res) => {\n'
        "  const v = validatePathInProject(ASSETS_DIR, req.query.target);\n"
        "  if (!v.valid) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(v.resolved));\n"
        "});\n\n"
        'app.get("/kept-validate-tainted-root", (req, res) => {\n'
        '  const v = validatePathInProject(req.query.root, "a.txt");\n'
        "  if (!v.valid) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(v.resolved));\n"
        "});\n\n"
        'app.get("/kept-validate-leaks-raw", (req, res) => {\n'
        "  const v = validateLeaksRaw(ASSETS_DIR, req.query.target);\n"
        "  if (!v.valid) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(v.raw));\n"
        "});\n\n"
        'app.get("/kept-validate-with-rel", (req, res) => {\n'
        "  const v = validateWithRel(ASSETS_DIR, req.query.target);\n"
        "  if (!v.valid) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(v.rel));\n"
        "});\n\n"
        'app.get("/kept-validate-with-call", (req, res) => {\n'
        "  const v = validateWithCall(ASSETS_DIR, req.query.target);\n"
        "  res.send(fs.readFileSync(v.out));\n"
        "});\n",
        encoding="utf-8",
    )
    got = _got(scan(tmp_path, load_rules()))
    assert ("app.js", 9, "http_input") not in got
    assert ("app.js", 21, "http_input") not in got
    assert ("app.js", 15, "http_input") in got
    assert ("app.js", 27, "http_input") in got
    assert ("app.js", 33, "http_input") in got
    assert ("app.js", 39, "http_input") in got
    assert ("app.js", 44, "http_input") in got


@needs_engines
def test_crossfile_ts_ret_abs_and_nested_arg_not_suppressed(tmp_path):
    (tmp_path / "helpers.js").write_text(
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        'const BASE = "/srv/base";\n'
        'const OTHER = "/srv/other";\n\n'
        "function resolveOther(p) {\n"
        '  if (!path.resolve(p).startsWith(BASE + "/")) return null;\n'
        "  return path.resolve(OTHER, p);\n"
        "}\n\n"
        "function readUnderOther(p) {\n"
        "  return fs.readFileSync(path.join(OTHER, p));\n"
        "}\n\n"
        "function wrapRead(p) {\n"
        '  if (!path.resolve(p).startsWith(BASE + "/")) return null;\n'
        "  return path.resolve(readUnderOther(p));\n"
        "}\n\n"
        "module.exports = { resolveOther, wrapRead };\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        'const fs = require("fs");\n'
        'const express = require("express");\n'
        'const { resolveOther, wrapRead } = require("./helpers");\n'
        "const app = express();\n\n"
        'app.get("/other", (req, res) => {\n'
        "  const p = resolveOther(req.query.p);\n"
        "  if (!p) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(p));\n"
        "});\n\n"
        'app.get("/wrap", (req, res) => {\n'
        "  res.send(wrapRead(req.query.p));\n"
        "});\n",
        encoding="utf-8",
    )
    got = _got(scan(tmp_path, load_rules()))
    assert ("app.js", 9, "http_input") in got
    assert ("helpers.js", 12, "http_input") in got


@needs_engines
def test_cross_file_callback_inside_unresolved_try_catch(tmp_path):
    # Matches the git-mcp-server shape: server.tool(...) wraps the cross-file call
    # inside an inline arrow passed to an unresolved ErrorHandler.tryCatch helper.
    (tmp_path / "logic.ts").write_text(
        'import { execSync } from "child_process";\n\n'
        "export function gitLogLogic(params: { repo: string }): string {\n"
        '  return execSync("git log " + params.repo).toString();\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        'import { gitLogLogic } from "./logic.js";\n\n'
        "declare const ErrorHandler: { tryCatch(fn: () => Promise<string>): Promise<string> };\n"
        "declare const server: any;\n\n"
        'server.tool("git_log", {}, async (params: { repo: string }) =>\n'
        "  ErrorHandler.tryCatch(async () => {\n"
        "    return gitLogLogic(params);\n"
        "  })\n"
        ");\n\n"
        'server.tool("git_safe", {}, async (_params: { repo: string }) =>\n'
        "  ErrorHandler.tryCatch(async () => {\n"
        '    return gitLogLogic({ repo: "fixed" });\n'
        "  })\n"
        ");\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    got = _got(result)
    assert ("logic.ts", 4, "tool_param") in got
    assert all(f.flow[0].line != 12 for f in result.findings)


@needs_engines
def test_cross_file_callback_inside_array_foreach_and_three_file_chain(tmp_path):
    (tmp_path / "shell.ts").write_text(
        'import { execSync } from "child_process";\n\n'
        "export function runShell(cmd: string): string {\n"
        "  return execSync(cmd).toString();\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "mid.ts").write_text(
        'import { runShell } from "./shell.js";\n\n'
        "declare function tryCatch(fn: () => string): string;\n\n"
        "export function wrap(cmd: string): string {\n"
        "  return tryCatch(() => runShell(cmd));\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        'import express from "express";\n'
        'import { wrap } from "./mid.js";\n'
        'import { runShell } from "./shell.js";\n\n'
        "const app = express();\n\n"
        'app.get("/a", (req, res) => {\n'
        "  [1].forEach(() => {\n"
        "    runShell(req.query.cmd as string);\n"
        "  });\n"
        '  res.send("ok");\n'
        "});\n\n"
        'app.get("/b", (req, res) => {\n'
        "  res.send(wrap(req.query.cmd as string));\n"
        "});\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    flows = [_files(f) for f in result.findings if f.rule == "ts-command-injection.http_input"]
    assert ["app.ts", "shell.ts"] in flows
    assert ["app.ts", "mid.ts", "shell.ts"] in flows
